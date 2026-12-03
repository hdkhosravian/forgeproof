"""Declarative release installation, active-task pinning, CAS, and canary rollback (T091: AT-H5, AT-L4)."""
from __future__ import annotations

from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal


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


class ReleaseRegistry:
    """Installs independently approved declarative releases while keeping active tasks pinned to their start release."""

    def __init__(self, journal: AuthorityJournal):
        self.journal = journal
        self._releases: dict[str, DeclarativeRelease] = {}
        self._proposals: dict[str, DeclarativeRelease] = {}
        self._active_pointer: dict[str, str] = {}  # scope -> release_id
        self._previous_pointer: dict[str, str] = {}  # scope -> prior release_id for rollback
        self._pointer_version: dict[str, int] = {}  # scope -> monotonic CAS version
        self._task_pins: dict[str, str] = {}  # task_id -> pinned release_id
        self._revalidation_required: set[str] = set()  # release_ids blocked until revalidated
        self._replay_from_journal()

    def _replay_from_journal(self) -> None:
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            p = entry.body
            if entry.event_type == "DECLARATIVE_RELEASE_INSTALLED":
                scope = entry.entity
                rel = DeclarativeRelease(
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
                self._releases[rel.release_id] = rel
                self._proposals[rel.release_id] = rel
                if scope in self._active_pointer:
                    self._previous_pointer[scope] = self._active_pointer[scope]
                self._active_pointer[scope] = rel.release_id
                self._pointer_version[scope] = int(p["pointer_version"])
            elif entry.event_type == "DECLARATIVE_RELEASE_ROLLED_BACK":
                scope = entry.entity
                self._active_pointer[scope] = str(p["restored_release_id"])
                self._pointer_version[scope] = int(p["pointer_version"])
            elif entry.event_type == "RELEASE_REVALIDATION_REQUIRED":
                for rel_id in p.get("affected_releases", ()):
                    self._revalidation_required.add(str(rel_id))
            elif entry.event_type == "RELEASE_REVALIDATION_COMPLETED":
                if bool(p.get("passed")):
                    self._revalidation_required.discard(str(p["release_id"]))

    def submit_proposal(self, release: DeclarativeRelease) -> None:
        """Retain concurrent proposals without lost updates."""
        if release.contains_executable:
            raise ReleaseRegistryError("executable changes rejected from declarative skill registry")
        if release.proposer_id == release.reviewer_id or not release.reviewer_id:
            raise ReleaseRegistryError("self-approval or missing independent reviewer rejected")
        if type(release.canary_percentage) is not int or not (1 <= release.canary_percentage <= 100):
            raise ReleaseRegistryError("canary_percentage must be an integer between 1 and 100")
        self._proposals[release.release_id] = release

    def install_release(
        self,
        release: DeclarativeRelease,
        *,
        expected_pointer_version: int,
        operation_key: str,
    ) -> int:
        """Atomically promote an independently approved declarative release via CAS."""
        if release.contains_executable:
            raise ReleaseRegistryError("executable changes rejected from declarative skill registry")
        if not release.reviewer_id or release.proposer_id == release.reviewer_id:
            raise ReleaseRegistryError("independent reviewer approval required; self-approval denied")
        if type(release.canary_percentage) is not int or not (1 <= release.canary_percentage <= 100):
            raise ReleaseRegistryError("canary_percentage must be an integer between 1 and 100")

        cur_ver = self._pointer_version.get(release.scope, 0)
        if expected_pointer_version != cur_ver:
            raise ReleaseRegistryError(
                f"stale promotion CAS for scope '{release.scope}': expected {expected_pointer_version} != current {cur_ver}"
            )

        new_ver = cur_ver + 1
        # Record durable intent BEFORE mutating in-memory pointers.
        self.journal.append(
            "DECLARATIVE_RELEASE_INSTALLED",
            release.scope,
            operation_key,
            {
                "release_id": release.release_id,
                "version": release.version,
                "proposer_id": release.proposer_id,
                "reviewer_id": release.reviewer_id,
                "composition_digest": release.composition_digest,
                "profile_revision": release.profile_revision,
                "referenced_interfaces": sorted(release.referenced_interfaces),
                "pointer_version": new_ver,
                "canary_percentage": release.canary_percentage,
            },
        )
        self._releases[release.release_id] = release
        self._proposals[release.release_id] = release
        if release.scope in self._active_pointer:
            self._previous_pointer[release.scope] = self._active_pointer[release.scope]
        self._active_pointer[release.scope] = release.release_id
        self._pointer_version[release.scope] = new_ver
        return new_ver

    def rollback_canary(self, scope: str, *, operation_key: str) -> str:
        """Restore the previous release pointer for the affected scope only."""
        prev = self._previous_pointer.get(scope)
        if prev is None:
            raise ReleaseRegistryError(f"no previous release available for rollback in scope '{scope}'")
        new_ver = self._pointer_version.get(scope, 0) + 1
        self.journal.append(
            "DECLARATIVE_RELEASE_ROLLED_BACK",
            scope,
            operation_key,
            {"restored_release_id": prev, "pointer_version": new_ver},
        )
        self._active_pointer[scope] = prev
        self._pointer_version[scope] = new_ver
        return prev

    def pin_task(self, task_id: str, scope: str) -> str:
        """Pin a newly starting task to the current active release for its scope."""
        rel_id = self._active_pointer.get(scope)
        if rel_id is None:
            raise LookupError(f"no active release for scope '{scope}'")
        if rel_id in self._revalidation_required:
            raise ReleaseRegistryError(
                f"release '{rel_id}' requires revalidation after breaking referenced interface change"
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
        return release_id in self._revalidation_required

    def task_release(self, task_id: str) -> str:
        """Active tasks remain pinned to the release they started with while still trusted."""
        if task_id not in self._task_pins:
            raise LookupError(f"task '{task_id}' not pinned")
        return self._task_pins[task_id]

    def current_release(self, scope: str) -> str | None:
        return self._active_pointer.get(scope)

    def proposals(self) -> tuple[str, ...]:
        return tuple(sorted(self._proposals.keys()))
