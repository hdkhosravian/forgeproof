"""Journal-fenced packet read grants with independent access windows (T046)."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from typing import Callable

from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.storage.blobs import BlobStore


class PacketReadDeniedError(PermissionError):
    """Packet is unavailable, expired, withdrawn, revoked, or outside caller ACL."""

    def __init__(self, message: str, *, code: str = "DENIED"):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class FencedPacketRead:
    dispatch_id: str
    task: str
    packet_id: str
    recipient: str
    manifest_bytes: bytes
    dispatched_seq: int


class FencedMailboxReader:
    """Evaluates live ACL, trust, withdrawal, trusted target freshness, and access window atomically at read time."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        blob_store: BlobStore,
        *,
        clock: Callable[[], float],
        acl_check: Callable[[str, str], bool],
        target_observer: Callable[[str, str], str] | None = None,
        require_trusted_target_observer: bool = False,
        inventory=None,
    ):
        self.inventory = inventory  # optional StorageInventory: a missing payload freezes its dependents
        self.journal = journal
        self.projection = projection
        self.blob_store = blob_store
        self.clock = clock
        if not callable(acl_check):
            raise ValueError("a live source ACL check is mandatory; there is no default allow")
        self.acl_check = acl_check
        self.target_observer = target_observer
        self.require_trusted_target_observer = require_trusted_target_observer

    def read_packet(
        self,
        *,
        task: str,
        recipient: str,
        operation_key: str | None = None,
        before_bytes_hook: Callable[[str], None] | None = None,
        require_fresh_target: bool = False,
        target_observation_status: str | None = None,
    ) -> FencedPacketRead:
        """Atomically authorize against current policy and persist READ_DISPATCHED before releasing bytes."""
        if type(task) is not str or not task or type(recipient) is not str or not recipient:
            raise ValueError("invalid task or recipient")

        with self.journal.sequenced():
            self.projection.replay()
            row = self.projection.conn.execute(
                """SELECT packet_id, recipient, manifest_blob, access_until_s, withdrawn, subject
                   FROM auth_mailbox_packets WHERE task=?""",
                (task,),
            ).fetchone()
            if row is None:
                raise PacketReadDeniedError("packet unavailable", code="UNAVAILABLE")
            packet_id, allowed_recipient, manifest_blob, access_until_s, withdrawn, subject = row
            if allowed_recipient != recipient:
                raise PacketReadDeniedError("recipient mismatch", code="RECIPIENT_MISMATCH")
            if withdrawn:
                raise PacketReadDeniedError("packet withdrawn", code="WITHDRAWN")
            if self.inventory is not None:
                try:
                    self.inventory.require_unfrozen(task)
                except AuthorityFrozenError as exc:
                    raise PacketReadDeniedError(str(exc), code="FROZEN") from exc
            if self.projection.is_revoked("principal", recipient) or self.projection.is_revoked("task", task):
                raise PacketReadDeniedError("authority revoked", code="REVOKED")
            contract = self.projection.get_contract(task)
            if contract is not None and self.projection.is_revoked("release", contract["release"]):
                raise PacketReadDeniedError("release revoked", code="REVOKED")
            # Current trust: a key whose receipts backed this packet is no longer valid for new grants.
            for key_id in self.projection.packet_signers(task):
                row = self.projection.conn.execute(
                    "SELECT revoked_seq FROM auth_trust_keys WHERE key_id=?", (key_id,)
                ).fetchone()
                if row is None or row[0] is not None:
                    raise PacketReadDeniedError("packet signer key revoked", code="REVOKED")
            # Evidence recorded after publication (contradiction, untriaged intake) holds the subject at read time.
            held = self.projection.blocking_diagnostics(task, subject, include_requirements=False)
            if held:
                raise PacketReadDeniedError(f"evidence frontier holds subject: {held[0]}", code="EVIDENCE_HOLD")
            if self.acl_check(recipient, task) is not True:
                raise PacketReadDeniedError("source ACL denied", code="ACL_DENIED")
            if require_fresh_target or self.require_trusted_target_observer or target_observation_status is not None:
                if self.target_observer is not None:
                    try:
                        observed_status = self.target_observer(task, packet_id)
                    except Exception as exc:
                        raise PacketReadDeniedError(
                            f"fresh-target retrieval blocked: observer error: {exc}",
                            code="TARGET_UNFRESH",
                        ) from exc
                elif self.require_trusted_target_observer:
                    raise PacketReadDeniedError(
                        "fresh-target retrieval blocked: trusted target observer unavailable",
                        code="TARGET_UNFRESH",
                    )
                else:
                    observed_status = target_observation_status
                if observed_status != "MATCHED_AT_OBSERVATION":
                    raise PacketReadDeniedError(
                        f"fresh-target retrieval blocked: target status={observed_status or 'UNKNOWN'}",
                        code="TARGET_UNFRESH",
                    )

            now = float(self.clock())
            # Independent packet access window: survives execution epoch expiry until access_until_s.
            if now < 0 or now >= int(access_until_s):
                raise PacketReadDeniedError("packet access window expired", code="EXPIRED")

            # Verify manifest bytes exist and match digest before recording grant.
            manifest_bytes = self.blob_store.read(manifest_blob)

            # A caller-keyed retry must replay the same grant, so derive its id from the key.
            dispatch_id = (
                hashlib.sha256(f"forgeproof.read.v1\0{task}\0{operation_key}".encode()).hexdigest()[:32]
                if operation_key
                else uuid.uuid4().hex
            )
            op_key = operation_key or f"read-dispatch:{task}:{packet_id}:{dispatch_id}"
            entry = self.journal.append(
                "READ_DISPATCHED",
                task,
                op_key,
                {
                    "dispatch_id": dispatch_id,
                    "packet_id": packet_id,
                    "recipient": recipient,
                    "manifest_blob": manifest_blob,
                },
                payload_digests=(manifest_blob,),
            )
            self.projection.replay()

        if before_bytes_hook is not None:
            before_bytes_hook(dispatch_id)

        with self.journal.sequenced():
            self.journal.append(
                "READ_COMPLETED",
                task,
                f"read-complete:{dispatch_id}",
                {"dispatch_id": dispatch_id, "packet_id": packet_id, "recipient": recipient},
            )
            self.projection.replay()
        return FencedPacketRead(
            dispatch_id=dispatch_id,
            task=task,
            packet_id=packet_id,
            recipient=recipient,
            manifest_bytes=manifest_bytes,
            dispatched_seq=entry.sequence,
        )

    def dispatched_recipients(self, packet_id: str) -> set[str]:
        """Return all recipients with a persisted READ_DISPATCHED grant for withdrawal notices."""
        with self.journal.sequenced():
            self.projection.replay()
            rows = self.projection.conn.execute(
                "SELECT DISTINCT recipient FROM auth_read_dispatches WHERE packet_id=?",
                (packet_id,),
            ).fetchall()
            return {str(r[0]) for r in rows}
