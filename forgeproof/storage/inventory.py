"""Journal retention root inventory and replay blob verification with GC disabled (T047)."""
from __future__ import annotations

from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal
from forgeproof.storage.blobs import BlobIntegrityError, BlobStore

# Automatic deletion stays disabled until explicit pin/delete GC arbitration passes (T094).
AUTO_GC_ENABLED = False


@dataclass(frozen=True)
class InventoryReport:
    verified_roots: frozenset[str]
    missing_roots: dict[str, tuple[str, ...]]  # digest -> affected entities
    frozen_entities: frozenset[str]
    auto_gc_enabled: bool = AUTO_GC_ENABLED


class StorageInventory:
    """Inventories all journaled payload roots and verifies blobs on replay."""

    def __init__(self, journal: AuthorityJournal, blob_store: BlobStore):
        self.journal = journal
        self.blob_store = blob_store
        self.auto_gc_enabled = False
        self._frozen_entities: set[str] = set()
        self._extra_frozen: set[str] = set()  # entities frozen by caller-supplied roots, not journal-derived

    def verify_replay_roots(self, *, extra_roots: dict[str, str] | None = None) -> InventoryReport:
        """Check journal/witness continuity and verify every referenced payload blob.

        An unknown/missing journal interval raises AuthorityFrozenError for the domain.
        A missing payload blob freezes its dependent decision graph entities.
        """
        # Missing journal interval or witness mismatch freezes the entire authority domain.
        self.journal.verify_continuity(verify_payloads=False)
        entries = self.journal.read_entries(after_sequence=0, verify_payloads=False)

        digest_to_entities: dict[str, set[str]] = {}
        for entry in entries:
            for digest in entry.payload_digests:
                digest_to_entities.setdefault(digest, set()).add(entry.entity)
        if extra_roots:
            for entity, digest in extra_roots.items():
                digest_to_entities.setdefault(digest, set()).add(entity)

        verified: set[str] = set()
        missing: dict[str, tuple[str, ...]] = {}
        frozen: set[str] = set()

        for digest, entities in sorted(digest_to_entities.items()):
            try:
                self.blob_store.read(digest)
                verified.add(digest)
            except (FileNotFoundError, BlobIntegrityError, ValueError, OSError):
                missing[digest] = tuple(sorted(entities))
                frozen.update(entities)

        self._frozen_entities = frozen  # a verified restore of the blob clears its dependents
        self._extra_frozen = {e for e, d in (extra_roots or {}).items() if d in missing}
        return InventoryReport(
            verified_roots=frozenset(verified),
            missing_roots=missing,
            frozen_entities=frozenset(self._frozen_entities),
            auto_gc_enabled=self.auto_gc_enabled,
        )

    def is_entity_frozen(self, entity: str) -> bool:
        return entity in self._frozen_entities

    def require_unfrozen(self, entity: str) -> None:
        """Fail closed at a boundary: re-verify the entity's journaled payload roots now, not at last scan."""
        if self.journal.frozen:
            raise AuthorityFrozenError(self.journal.frozen_reason or "domain frozen")
        digests = {
            d for e in self.journal.read_entries() if e.entity == entity for d in e.payload_digests
        }  # read_entries verifies continuity and freezes the domain on a missing interval
        for digest in sorted(digests):
            try:
                self.blob_store.read(digest)
            except (FileNotFoundError, BlobIntegrityError, ValueError, OSError):
                self._frozen_entities.add(entity)
                break
        else:
            if entity not in self._extra_frozen:
                self._frozen_entities.discard(entity)
        if entity in self._frozen_entities:
            raise AuthorityFrozenError(
                f"dependent decision graph for '{entity}' frozen due to missing payload"
            )
