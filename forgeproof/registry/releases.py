"""Declarative release installation, active-task pinning, CAS, and canary rollback (T091: AT-H5, AT-L4)."""
from __future__ import annotations

import hashlib
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError


class ReleaseRegistryError(PermissionError):
    """Release proposal failed CAS, self-approval, executable-code ban, or scope validation."""


@dataclass(frozen=True)
class DeclarativeRelease:
    release_id: str
    version: int
    scope: str
    proposer_id: str
    reviewer_id: str
    composition_digest: str
    profile_revision: str
    contains_executable: bool = False
    canary_percentage: int = 100
    referenced_interfaces: frozenset[str] = frozenset()


def _release_body(r: DeclarativeRelease) -> dict:
    return {
        "release_id": r.release_id,
        "version": r.version,
        "proposer_id": r.proposer_id,
        "reviewer_id": r.reviewer_id,
        "composition_digest": r.composition_digest,
        "profile_revision": r.profile_revision,
        "referenced_interfaces": sorted(r.referenced_interfaces),
        "canary_percentage": r.canary_percentage,
    }


def _release_from_body(scope: str, p: dict) -> DeclarativeRelease:
    return DeclarativeRelease(
        release_id=str(p["release_id"]),
        version=int(p["version"]),
        scope=scope,
        proposer_id=str(p["proposer_id"]),
        reviewer_id=str(p["reviewer_id"]),
        composition_digest=str(p["composition_digest"]),
        profile_revision=str(p.get("profile_revision", "")),
        contains_executable=False,
        canary_percentage=int(p.get("canary_percentage", 100)),
        referenced_interfaces=frozenset(p.get("referenced_interfaces", ())),
    )


def _validate_release(release: DeclarativeRelease) -> None:
    if release.contains_executable:
        raise ReleaseRegistryError("executable changes rejected from declarative skill registry")
    if not release.reviewer_id or release.proposer_id == release.reviewer_id:
        raise ReleaseRegistryError("independent reviewer approval required; self-approval denied")
    if type(release.canary_percentage) is not int or not (1 <= release.canary_percentage <= 100):
        raise ReleaseRegistryError("canary_percentage must be an integer between 1 and 100")
    if any(type(v) is not str or not v for v in (release.release_id, release.scope, release.composition_digest)):
        raise ReleaseRegistryError("release_id, scope and composition_digest must be non-empty strings")


class ReleaseRegistry:
    """Installs independently approved declarative releases while keeping active tasks pinned to their start release.

    All state is rebuilt from the authority journal under the journal sequencer, so CAS, pins, proposals and
    revocations hold across concurrent threads, registry instances and restarts.
    """

    def __init__(self, journal: AuthorityJournal):
        self.journal = journal
        self._lock = threading.RLock()
        self._reset()
        with self._txn():
            pass

    def _reset(self) -> None:
        self._releases: dict[str, DeclarativeRelease] = {}
        self._proposals: dict[str, DeclarativeRelease] = {}
        self._active_pointer: dict[str, str] = {}  # scope -> release_id
        self._history: dict[str, list[str]] = {}  # scope -> superseded release ids (rollback stack)
        self._pointer_version: dict[str, int] = {}  # scope -> monotonic CAS version
        self._task_pins: dict[str, str] = {}  # task_id -> pinned release_id
        self._revalidation_required: set[str] = set()  # release_ids blocked until revalidated
        self._revoked_releases: set[str] = set()
        self._install_ops: dict[str, int] = {}  # operation_key -> pointer_version it produced
        self._rollback_ops: dict[str, tuple[str, str]] = {}  # operation_key -> (scope, restored release)

    @contextmanager
    def _txn(self) -> Iterator[None]:
        with self._lock, self.journal.sequenced():
            self._replay_from_journal()
            yield

    def _replay_from_journal(self) -> None:
        self._reset()
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            p = entry.body
            scope = entry.entity
            if entry.event_type == "DECLARATIVE_RELEASE_PROPOSED":
                rel = _release_from_body(scope, p)
                self._proposals[rel.release_id] = rel
            elif entry.event_type == "DECLARATIVE_RELEASE_INSTALLED":
                rel = _release_from_body(scope, p)
                self._releases[rel.release_id] = rel
                self._proposals[rel.release_id] = rel
                if scope in self._active_pointer:
                    self._history.setdefault(scope, []).append(self._active_pointer[scope])
                self._active_pointer[scope] = rel.release_id
                self._pointer_version[scope] = int(p["pointer_version"])
                self._install_ops[entry.operation_key] = int(p["pointer_version"])
            elif entry.event_type == "DECLARATIVE_RELEASE_ROLLED_BACK":
                restored = str(p["restored_release_id"])
                hist = self._history.get(scope, [])
                if hist and hist[-1] == restored:
                    hist.pop()
                self._active_pointer[scope] = restored
                self._pointer_version[scope] = int(p["pointer_version"])
                self._rollback_ops[entry.operation_key] = (scope, restored)
            elif entry.event_type == "TASK_RELEASE_PINNED":
                self._task_pins.setdefault(scope, str(p["release_id"]))
            elif entry.event_type == "AUTHORITY_REVOKED" and p.get("scope_type") == "release":
                self._revoked_releases.add(str(p["target_id"]))
            elif entry.event_type == "RELEASE_REVALIDATION_REQUIRED":
                for rel_id in p.get("affected_releases", ()):
                    self._revalidation_required.add(str(rel_id))
            elif entry.event_type == "RELEASE_REVALIDATION_COMPLETED":
                if bool(p.get("passed")):
                    self._revalidation_required.discard(str(p["release_id"]))

    def submit_proposal(self, release: DeclarativeRelease) -> None:
        """Journal concurrent proposals so none is lost; a different body under one release_id is a conflict."""
        _validate_release(release)
        with self._txn():
            existing = self._proposals.get(release.release_id)
            if existing is not None and existing != release:
                raise ReleaseRegistryError(f"release_id '{release.release_id}' already proposed with different content")
            try:
                self.journal.append(
                    "DECLARATIVE_RELEASE_PROPOSED",
                    release.scope,
                    f"propose:{release.release_id}",
                    _release_body(release),
                )
            except JournalConflictError as exc:
                raise ReleaseRegistryError(str(exc)) from exc
            self._proposals[release.release_id] = release

    def install_release(
        self,
        release: DeclarativeRelease,
        *,
        expected_pointer_version: int,
        operation_key: str,
    ) -> int:
        """Atomically promote an independently approved declarative release via CAS."""
        _validate_release(release)
        with self._txn():
            done = self._install_ops.get(operation_key)
            cur_ver = self._pointer_version.get(release.scope, 0)
            if done is None:
                # A lost-ack retry (same operation_key) skips CAS and is checked by the journal for identical intent.
                if expected_pointer_version != cur_ver:
                    raise ReleaseRegistryError(
                        f"stale promotion CAS for scope '{release.scope}': expected {expected_pointer_version} != current {cur_ver}"
                    )
                if release.release_id in self._releases:
                    raise ReleaseRegistryError(f"release_id '{release.release_id}' is already installed")
            if release.release_id in self._revoked_releases:
                raise ReleaseRegistryError(f"release '{release.release_id}' is revoked")
            new_ver = done if done is not None else cur_ver + 1
            # Record durable intent BEFORE any in-memory state is rebuilt from the journal.
            try:
                self.journal.append(
                    "DECLARATIVE_RELEASE_INSTALLED",
                    release.scope,
                    operation_key,
                    {**_release_body(release), "pointer_version": new_ver},
                )
            except JournalConflictError as exc:
                raise ReleaseRegistryError(str(exc)) from exc
            self._replay_from_journal()
            return new_ver

    def rollback_canary(self, scope: str, *, operation_key: str) -> str:
        """Restore the previous release pointer for the affected scope only."""
        with self._txn():
            done = self._rollback_ops.get(operation_key)
            if done is not None:
                if done[0] != scope:
                    raise ReleaseRegistryError("operation_key reused for another scope")
                return done[1]
            hist = self._history.get(scope)
            if not hist:
                raise ReleaseRegistryError(f"no previous release available for rollback in scope '{scope}'")
            prev = hist[-1]
            if prev in self._revoked_releases:
                raise ReleaseRegistryError(f"previous release '{prev}' is revoked; cannot roll back to it")
            self.journal.append(
                "DECLARATIVE_RELEASE_ROLLED_BACK",
                scope,
                operation_key,
                {"restored_release_id": prev, "pointer_version": self._pointer_version.get(scope, 0) + 1},
            )
            self._replay_from_journal()
            return prev

    def pin_task(self, task_id: str, scope: str) -> str:
        """Pin a newly starting task to the current active release; an already pinned task keeps its release."""
        if type(task_id) is not str or not task_id:
            raise ValueError("task_id required")
        with self._txn():
            existing = self._task_pins.get(task_id)
            if existing is not None:
                if self._releases[existing].scope != scope:
                    raise ReleaseRegistryError(f"task '{task_id}' is already pinned in another scope")
                return self.task_release(task_id)
            rel_id = self._active_pointer.get(scope)
            if rel_id is None:
                raise LookupError(f"no active release for scope '{scope}'")
            active = self._releases[rel_id]
            stable = self._history.get(scope, [None])[-1]
            if active.canary_percentage < 100 and stable is not None:
                # Deterministic canary routing: only tasks whose id hashes into the canary share see the new release.
                bucket = int(hashlib.sha256(f"{rel_id}\0{task_id}".encode()).hexdigest()[:8], 16) % 100
                if bucket >= active.canary_percentage:
                    rel_id = stable
            if rel_id in self._revoked_releases:
                raise ReleaseRegistryError(f"release '{rel_id}' is revoked")
            if rel_id in self._revalidation_required:
                raise ReleaseRegistryError(
                    f"release '{rel_id}' requires revalidation after breaking referenced interface change"
                )
            self.journal.append(
                "TASK_RELEASE_PINNED", task_id, f"pin-task:{task_id}", {"release_id": rel_id, "scope": scope}
            )
            self._task_pins[task_id] = rel_id
            return rel_id

    def handle_interface_change(
        self,
        *,
        changed_interface: str,
        breaking: bool,
        operation_key: str,
    ) -> tuple[str, ...]:
        """Mark ONLY releases referencing a breaking changed interface for revalidation (AT-L4: no mass expiry)."""
        if not breaking:
            return ()
        with self._txn():
            affected = [
                rel_id
                for rel_id, rel in sorted(self._releases.items())
                if changed_interface in rel.referenced_interfaces
            ]
            if affected:
                self.journal.append(
                    "RELEASE_REVALIDATION_REQUIRED",
                    changed_interface,
                    operation_key,
                    {"changed_interface": changed_interface, "affected_releases": affected},
                )
                self._revalidation_required.update(affected)
            return tuple(affected)

    def complete_revalidation(
        self,
        *,
        release_id: str,
        reviewer_id: str,
        passed: bool,
        operation_key: str,
    ) -> bool:
        """Unblock a release requiring revalidation ONLY after independent passing revalidation."""
        with self._txn():
            rel = self._releases.get(release_id)
            if rel is None:
                raise LookupError(f"unknown release '{release_id}'")
            if not reviewer_id or reviewer_id == rel.proposer_id:
                raise ReleaseRegistryError("independent reviewer required to clear revalidation")
            self.journal.append(
                "RELEASE_REVALIDATION_COMPLETED",
                release_id,
                operation_key,
                {"release_id": release_id, "reviewer_id": reviewer_id, "passed": bool(passed)},
            )
            if passed:
                self._revalidation_required.discard(release_id)
            return bool(passed)

    def requires_revalidation(self, release_id: str) -> bool:
        with self._txn():
            return release_id in self._revalidation_required

    def is_revoked(self, release_id: str) -> bool:
        with self._txn():
            return release_id in self._revoked_releases

    def task_release(self, task_id: str) -> str:
        """Active tasks remain pinned to the release they started with while that release is still trusted."""
        with self._txn():
            if task_id not in self._task_pins:
                raise LookupError(f"task '{task_id}' not pinned")
            rel_id = self._task_pins[task_id]
            if rel_id in self._revoked_releases:
                raise ReleaseRegistryError(f"task '{task_id}' is pinned to revoked release '{rel_id}'")
            return rel_id

    def current_release(self, scope: str) -> str | None:
        with self._txn():
            return self._active_pointer.get(scope)

    def proposals(self) -> tuple[str, ...]:
        with self._txn():
            return tuple(sorted(self._proposals.keys()))
