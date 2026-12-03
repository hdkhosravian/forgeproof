"""GC pin/delete arbitration and erasure tombstone replay (T094: AT-N04, AT-C03)."""
from __future__ import annotations

import threading
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.storage.blobs import BlobStore


class ErasedDataError(PermissionError):
    """Requested object or derived trace was erased; dependent claims remain held."""


@dataclass(frozen=True)
class SweepResult:
    deleted_digests: tuple[str, ...]
    preserved_pinned_digests: tuple[str, ...]


class PinAndErasureManager:
    """Serializes pin vs delete arbitration and enforces journaled erasure tombstones across restore."""

    def __init__(self, journal: AuthorityJournal, blob_store: BlobStore):
        self.journal = journal
        self.blob_store = blob_store
        self._lock = threading.Lock()
        self._pins: dict[str, set[str]] = {}  # digest -> set of pin_ids
        self._derived_links: dict[str, set[str]] = {}  # source_digest -> derived_digests/claim_ids
        self._tenant_owners: dict[str, str] = {}  # digest -> owning tenant_id

    def pin(self, digest: str, pin_id: str) -> None:
        with self._lock:
            self._pins.setdefault(digest, set()).add(pin_id)

    def unpin(self, digest: str, pin_id: str) -> None:
        with self._lock:
            pins = self._pins.get(digest)
            if pins is not None:
                pins.discard(pin_id)
                if not pins:
                    del self._pins[digest]

    def link_derived(self, source_digest: str, derived_id: str) -> None:
        with self._lock:
            self._derived_links.setdefault(source_digest, set()).add(derived_id)

    def erase(self, digest: str, *, reason: str, operation_key: str) -> None:
        """Record a durable erasure tombstone in the journal and purge live bytes immediately."""
        with self._lock:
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

    def replay_erasure_tombstones(self) -> tuple[str, ...]:
        """Purge any re-materialized blob bytes from an old backup that match a journaled tombstone."""
        erased = self.erased_digests()
        purged: list[str] = []
        with self._lock:
            for digest in sorted(erased):
                path = self.blob_store.blobs / digest
                if path.exists():
                    path.unlink(missing_ok=True)
                    purged.append(digest)
        return tuple(purged)

    def is_claim_held_by_erasure(self, derived_or_claim_id: str) -> bool:
        erased = self.erased_digests()
        if derived_or_claim_id in erased:
            return True
        for src in erased:
            if derived_or_claim_id in self._derived_links.get(src, set()):
                return True
        return False

    def register_tenant_object(self, digest: str, tenant: str) -> None:
        if not digest or not tenant:
            raise ValueError("digest and tenant required")
        with self._lock:
            self._tenant_owners[digest] = tenant

    def read_with_erasure_check(self, digest: str, *, tenant: str | None = None) -> bytes:
        owner = self._tenant_owners.get(digest)
        if owner is not None and tenant != owner:
            raise PermissionError(f"foreign tenant '{tenant}' denied access to digest owned by '{owner}'")
        if self.is_claim_held_by_erasure(digest):
            raise ErasedDataError(f"digest '{digest}' or its source was erased")
        return self.blob_store.read(digest)

    def sweep_unpinned(self, candidate_digests: list[str]) -> SweepResult:
        """Safely arbitrate GC deletion against active pins and journal roots."""
        self.journal.verify_continuity()
        journal_roots = {
            d
            for e in self.journal.read_entries()
            for d in e.payload_digests
        }
        erased = self.erased_digests()
        deleted: list[str] = []
        preserved: list[str] = []
        with self._lock:
            for digest in candidate_digests:
                if digest in erased:
                    (self.blob_store.blobs / digest).unlink(missing_ok=True)
                    deleted.append(digest)
                elif digest in self._pins or digest in journal_roots:
                    preserved.append(digest)
                else:
                    (self.blob_store.blobs / digest).unlink(missing_ok=True)
                    deleted.append(digest)
        return SweepResult(tuple(deleted), tuple(preserved))
