"""GC pin/delete arbitration and erasure tombstone replay (T094: AT-N04, AT-C03)."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.storage.blobs import BlobStore

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def _require_hex64(digest: str) -> str:
    if type(digest) is not str or not _HEX64.fullmatch(digest):
        raise ValueError(f"invalid 64-hex digest: {digest!r}")
    return digest


class ErasedDataError(PermissionError):
    """Requested object or derived trace was erased; dependent claims remain held."""


@dataclass(frozen=True)
class SweepResult:
    deleted_digests: tuple[str, ...]
    preserved_pinned_digests: tuple[str, ...]


class PinAndErasureManager:
    """Serializes pin vs delete arbitration and enforces journaled pins and erasure tombstones across restore."""

    def __init__(self, journal: AuthorityJournal, blob_store: BlobStore):
        self.journal = journal
        self.blob_store = blob_store
        self._lock = threading.Lock()
        self._pins: dict[str, set[str]] = {}  # digest -> set of pin_ids
        self._derived_links: dict[str, set[str]] = {}  # source_digest -> derived_digests/claim_ids
        self._tenant_owners: dict[str, str] = {}  # digest -> owning tenant_id
        self._pin_transitions: dict[tuple[str, str], int] = {}
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()

    def _sync_from_journal_locked(self) -> None:
        self.journal.verify_continuity()
        pins: dict[str, set[str]] = {}
        derived_links: dict[str, set[str]] = {}
        tenant_owners: dict[str, str] = {}
        transitions: dict[tuple[str, str], int] = {}
        for entry in self.journal.read_entries():
            b = entry.body
            if entry.event_type == "DERIVED_ARTIFACT_LINKED":
                src = b.get("source_digest")
                drv = b.get("derived_id")
                if isinstance(src, str) and isinstance(drv, str):
                    derived_links.setdefault(src, set()).add(drv)
            elif entry.event_type == "TENANT_OBJECT_REGISTERED":
                dig = b.get("digest")
                ten = b.get("tenant")
                if isinstance(dig, str) and isinstance(ten, str):
                    tenant_owners[dig] = ten
            elif entry.event_type == "GC_PIN_RECORDED":
                dig = b.get("digest")
                pid = b.get("pin_id")
                if isinstance(dig, str) and isinstance(pid, str):
                    pins.setdefault(dig, set()).add(pid)
                    transitions[(dig, pid)] = transitions.get((dig, pid), 0) + 1
            elif entry.event_type == "GC_PIN_RELEASED":
                dig = b.get("digest")
                pid = b.get("pin_id")
                if isinstance(dig, str) and isinstance(pid, str):
                    pset = pins.get(dig)
                    if pset is not None:
                        pset.discard(pid)
                        if not pset:
                            del pins[dig]
                    transitions[(dig, pid)] = transitions.get((dig, pid), 0) + 1
            elif entry.event_type == "RETENTION_CLASS_RECORDED":
                if b.get("retention_class") == "audit_hold":
                    dig = b.get("digest")
                    hid = b.get("hold_id")
                    if isinstance(dig, str) and isinstance(hid, str) and hid:
                        pins.setdefault(dig, set()).add(f"audit-hold:{hid}")
            elif entry.event_type == "RETENTION_HOLD_RELEASED":
                dig = b.get("digest")
                hid = b.get("hold_id")
                if isinstance(dig, str) and isinstance(hid, str) and hid:
                    pid = f"audit-hold:{hid}"
                    pset = pins.get(dig)
                    if pset is not None:
                        pset.discard(pid)
                        if not pset:
                            del pins[dig]
        self._pins = pins
        self._derived_links = derived_links
        self._tenant_owners = tenant_owners
        self._pin_transitions = transitions

    def pin(self, digest: str, pin_id: str, *, operation_key: str | None = None) -> None:
        _require_hex64(digest)
        if type(pin_id) is not str or not pin_id:
            raise ValueError("pin_id required")
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            if pin_id in self._pins.get(digest, set()):
                return
            n = self._pin_transitions.get((digest, pin_id), 0) + 1
            op_key = operation_key or f"gc-pin:{digest}:{pin_id}:t{n}"
            self.journal.append(
                "GC_PIN_RECORDED",
                digest,
                op_key,
                {"digest": digest, "pin_id": pin_id},
            )
            self._sync_from_journal_locked()

    def unpin(self, digest: str, pin_id: str, *, operation_key: str | None = None) -> None:
        _require_hex64(digest)
        if type(pin_id) is not str or not pin_id:
            raise ValueError("pin_id required")
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            if pin_id not in self._pins.get(digest, set()):
                return
            n = self._pin_transitions.get((digest, pin_id), 0) + 1
            op_key = operation_key or f"gc-unpin:{digest}:{pin_id}:t{n}"
            self.journal.append(
                "GC_PIN_RELEASED",
                digest,
                op_key,
                {"digest": digest, "pin_id": pin_id},
            )
            self._sync_from_journal_locked()

    def link_derived(self, source_digest: str, derived_id: str) -> None:
        _require_hex64(source_digest)
        if type(derived_id) is not str or not derived_id:
            raise ValueError("derived_id required")
        with self.journal.sequenced(), self._lock:
            self.journal.append(
                "DERIVED_ARTIFACT_LINKED",
                source_digest,
                f"derive:{source_digest}:{derived_id}",
                {"source_digest": source_digest, "derived_id": derived_id},
            )
            self._derived_links.setdefault(source_digest, set()).add(derived_id)

    def erase(self, digest: str, *, reason: str, operation_key: str) -> None:
        """Record a durable erasure tombstone in the journal and purge live bytes immediately."""
        _require_hex64(digest)
        with self.journal.sequenced(), self._lock:
            self.journal.append(
                "DATA_ERASED_TOMBSTONE",
                digest,
                operation_key,
                {"digest": digest, "reason": reason},
            )
            path = self.blob_store.blobs / digest
            path.unlink(missing_ok=True)

    def erased_digests(self) -> frozenset[str]:
        """Replay journal tombstones so restored backups NEVER re-expose erased data."""
        self.journal.verify_continuity()
        return frozenset(
            e.entity
            for e in self.journal.read_entries()
            if e.event_type == "DATA_ERASED_TOMBSTONE"
        )

    def _erasure_closure(self, erased: frozenset[str]) -> set[str]:
        """Erased digests plus everything derived from them (traces, claims); caller holds the lock."""
        out = set(erased)
        stack = list(erased)
        while stack:
            for nxt in self._derived_links.get(stack.pop(), ()):
                if nxt not in out:
                    out.add(nxt)
                    stack.append(nxt)
        return out

    def replay_erasure_tombstones(self) -> tuple[str, ...]:
        """Purge any re-materialized blob bytes from an old backup that match a journaled tombstone."""
        purged: list[str] = []
        with self.journal.sequenced(), self._lock:
            erased = self.erased_digests()
            self._sync_from_journal_locked()
            for digest in sorted(self._erasure_closure(erased)):  # derived trace bytes are purged too
                if not _HEX64.fullmatch(digest):
                    continue
                path = self.blob_store.blobs / digest
                if path.exists():
                    path.unlink(missing_ok=True)
                    purged.append(digest)
        return tuple(purged)

    def is_claim_held_by_erasure(self, derived_or_claim_id: str) -> bool:
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            erased = self.erased_digests()
            visited: set[str] = set(erased)
            stack: list[str] = list(erased)
            while stack:
                cur = stack.pop()
                if cur == derived_or_claim_id:
                    return True
                for nxt in self._derived_links.get(cur, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        stack.append(nxt)
            return False

    def register_tenant_object(self, digest: str, tenant: str) -> None:
        _require_hex64(digest)
        if type(tenant) is not str or not tenant:
            raise ValueError("digest and tenant required")
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            existing = self._tenant_owners.get(digest)
            if existing is not None and existing != tenant:
                raise PermissionError(
                    f"digest '{digest}' already owned by tenant '{existing}'; reassignment to '{tenant}' denied"
                )
            self.journal.append(
                "TENANT_OBJECT_REGISTERED",
                digest,
                f"tenant-owner:{digest}",
                {"digest": digest, "tenant": tenant},
            )
            self._tenant_owners[digest] = tenant

    def read_with_erasure_check(self, digest: str, *, tenant: str | None = None) -> bytes:
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            owner = self._tenant_owners.get(digest)
        if owner is not None and tenant != owner:
            raise PermissionError(f"foreign tenant '{tenant}' denied access to digest owned by '{owner}'")
        if self.is_claim_held_by_erasure(digest):
            raise ErasedDataError(f"digest '{digest}' or its source was erased")
        return self.blob_store.read(digest)

    def sweep_unpinned(self, candidate_digests: list[str]) -> SweepResult:
        """Safely arbitrate GC deletion against durable pins and journal roots."""
        deleted: list[str] = []
        preserved: list[str] = []
        with self.journal.sequenced(), self._lock:
            self._sync_from_journal_locked()
            entries = self.journal.read_entries()
            journal_roots = {
                d
                for e in entries
                for d in e.payload_digests
            }
            erased = self._erasure_closure(
                frozenset(e.entity for e in entries if e.event_type == "DATA_ERASED_TOMBSTONE")
            )
            for digest in candidate_digests:
                _require_hex64(digest)
                if digest in erased:
                    (self.blob_store.blobs / digest).unlink(missing_ok=True)
                    deleted.append(digest)
                elif digest in self._pins or digest in journal_roots:
                    preserved.append(digest)
                else:
                    (self.blob_store.blobs / digest).unlink(missing_ok=True)
                    deleted.append(digest)
        return SweepResult(tuple(deleted), tuple(preserved))
