"""Deployment retention classes, audit holds, erasure replay, and recipient-tracking validation (T105: AT-C03)."""
from __future__ import annotations

from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.delivery.recipients import RecipientTracker, WithdrawalNotice
from forgeproof.storage.gc import ErasedDataError, PinAndErasureManager

RETENTION_CLASSES = frozenset({"short_packet", "audit_hold", "erasure_required"})


@dataclass(frozen=True)
class RetentionRecord:
    object_id: str
    retention_class: str
    digest: str
    expires_at_s: int | None
    hold_id: str | None


@dataclass(frozen=True)
class RetentionValidationReport:
    expired_packet_unreadable: bool
    audit_hold_preserved: bool
    erased_payload_purged_on_restore: bool
    derived_trace_suppressed: bool
    recipient_notices_complete: bool
    notices: tuple[WithdrawalNotice, ...]


class RetentionPolicyController:
    """Enforces deployment retention classes, legal/audit holds, tombstone replay, and recipient withdrawal tracking."""

    def __init__(
        self,
        journal: AuthorityJournal,
        gc_manager: PinAndErasureManager,
        reader: FencedMailboxReader,
        recipients: RecipientTracker,
    ):
        self.journal = journal
        self.gc_manager = gc_manager
        self.reader = reader
        self.recipients = recipients
        self._records: dict[str, RetentionRecord] = {}

    def register_retention(
        self,
        *,
        object_id: str,
        retention_class: str,
        digest: str,
        expires_at_s: int | None = None,
        hold_id: str | None = None,
        operation_key: str,
    ) -> RetentionRecord:
        if retention_class not in RETENTION_CLASSES:
            raise ValueError(f"unknown retention class: {retention_class}")
        if retention_class == "audit_hold" and not hold_id:
            raise ValueError("audit_hold requires explicit hold_id")
        with self.journal.sequenced():
            self.journal.append(
                "RETENTION_CLASS_RECORDED",
                object_id,
                operation_key,
                {
                    "object_id": object_id,
                    "retention_class": retention_class,
                    "digest": digest,
                    "expires_at_s": expires_at_s,
                    "hold_id": hold_id,
                },
            )
            if retention_class == "audit_hold":
                assert hold_id is not None
                self.gc_manager.pin(digest, f"audit-hold:{hold_id}")
        rec = RetentionRecord(object_id, retention_class, digest, expires_at_s, hold_id)
        self._records[object_id] = rec
        return rec

    def release_hold(
        self,
        *,
        object_id: str,
        hold_id: str,
        digest: str,
        operation_key: str,
    ) -> None:
        """Durably release an audit hold so subsequent GC sweeps may reclaim unpinned bytes."""
        if any(type(v) is not str or not v for v in (object_id, hold_id, digest, operation_key)):
            raise ValueError("object_id, hold_id, digest, and operation_key required")
        with self.journal.sequenced():
            self.journal.append(
                "RETENTION_HOLD_RELEASED",
                object_id,
                operation_key,
                {"object_id": object_id, "hold_id": hold_id, "digest": digest},
            )
            self.gc_manager.unpin(digest, f"audit-hold:{hold_id}")

    def verify_expiry_transition(
        self,
        *,
        task: str,
        recipient: str,
        advance_clock_fn,
    ) -> tuple[bool, bool, str | None]:
        """Prove recipient can read BEFORE expiry, advance ONLY the clock, and require an EXPIRED-specific denial."""
        # 1. Pre-expiry read MUST succeed for the authorized recipient.
        try:
            self.reader.read_packet(task=task, recipient=recipient)
            readable_before = True
        except PacketReadDeniedError:
            readable_before = False
        # 2. Advance ONLY the clock past access_until_s.
        advance_clock_fn()
        # 3. Post-expiry read MUST fail specifically with code == "EXPIRED".
        expired_after = False
        denial_code: str | None = None
        try:
            self.reader.read_packet(task=task, recipient=recipient)
        except PacketReadDeniedError as exc:
            denial_code = exc.code
            expired_after = exc.code == "EXPIRED"
        return readable_before, expired_after, denial_code

    def validate_deployment_controls(
        self,
        *,
        expired_packet_task: str,
        expired_packet_recipient: str,
        audit_hold_digest: str,
        erased_source_digest: str,
        derived_trace_id: str,
        restored_backup_bytes: bytes,
        revoked_packet_task: str,
        revoked_packet_id: str,
    ) -> RetentionValidationReport:
        """Validate T105 acceptance criteria end-to-end:
        1. Expired packet becomes unreadable specifically with code == 'EXPIRED' (not missing/mismatch).
        2. Audit hold preserves permitted audit material across GC sweep.
        3. Restore replays erasure tombstones and never re-exposes erased payload or derived traces.
        4. Recipient tracking emits withdrawal notices for all dispatched/interrupted recipients.
        """
        # 1. Expired packet unreadability — MUST be specifically EXPIRED, never UNAVAILABLE or RECIPIENT_MISMATCH!
        expired_unreadable = False
        try:
            self.reader.read_packet(task=expired_packet_task, recipient=expired_packet_recipient)
        except PacketReadDeniedError as exc:
            expired_unreadable = exc.code == "EXPIRED"

        # 2. Audit hold preservation across GC sweep.
        sweep = self.gc_manager.sweep_unpinned([audit_hold_digest])
        audit_preserved = (
            audit_hold_digest in sweep.preserved_pinned_digests
            and self.gc_manager.blob_store.read(audit_hold_digest) is not None
        )

        # 3. Simulate restoring old backup containing erased source bytes, then replay tombstones.
        self.gc_manager.link_derived(erased_source_digest, derived_trace_id)
        self.gc_manager.erase(
            erased_source_digest,
            reason="retention erasure_required",
            operation_key=f"erase:{erased_source_digest}",
        )
        # Re-materialize erased blob as if an old backup were restored.
        restored_path = self.gc_manager.blob_store.blobs / erased_source_digest
        restored_path.write_bytes(restored_backup_bytes)
        purged = self.gc_manager.replay_erasure_tombstones()
        erased_purged = erased_source_digest in purged and not restored_path.exists()

        derived_suppressed = False
        try:
            self.gc_manager.read_with_erasure_check(derived_trace_id)
        except ErasedDataError:
            derived_suppressed = True

        # 4. Recipient tracking and withdrawal notification.
        expected_recipients = self.recipients.possible_recipients(
            task=revoked_packet_task, packet_id=revoked_packet_id
        )
        notices = self.recipients.revoke_and_notify(
            task=revoked_packet_task,
            packet_id=revoked_packet_id,
            reason="retention withdrawal drill",
            operation_key=f"retention-withdraw:{revoked_packet_id}",
        )
        notified = {n.recipient for n in notices}
        notices_complete = set(expected_recipients).issubset(notified)

        return RetentionValidationReport(
            expired_packet_unreadable=expired_unreadable,
            audit_hold_preserved=audit_preserved,
            erased_payload_purged_on_restore=erased_purged,
            derived_trace_suppressed=derived_suppressed,
            recipient_notices_complete=notices_complete,
            notices=tuple(notices),
        )
