"""Journal-ordered conditional mailbox publication and withdrawal (T045)."""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass

from .evidence import EvidenceLedger
from .journal import AuthorityJournal
from .leases import LeaseExpiredError, LeaseManager
from .projection import AuthorityProjection, FenceViolationError, RevokedAuthorityError


@dataclass(frozen=True)
class PublishOutcome:
    status: str
    packet_id: str | None = None
    sequence: int | None = None
    notification_key: str | None = None
    reason: str = ""


class JournaledMailbox:
    """Serializes conditional mailbox commits in the authority journal."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        leases: LeaseManager,
        evidence: EvidenceLedger,
    ):
        self.journal = journal
        self.projection = projection
        self.leases = leases
        self.evidence = evidence
        self._publish_lock = threading.Lock()

    def publish(
        self,
        *,
        task: str,
        packet_id: str,
        recipient: str,
        manifest_blob: str,
        subject: str,
        expected_trust_revision: int,
        expected_contract_version: int,
        expected_plan_version: int,
        expected_evidence_revision: int,
        epoch_id: str,
        incarnation: int,
        lease_id: str,
        target_status: str,
        access_until_s: int,
        operation_key: str,
        verdict_covered: bool = True,
    ) -> PublishOutcome:
        """Atomically compare trust, plan, frontier, epoch, and evidence before committing publish."""
        if any(
            type(v) is not str or not v
            for v in (task, packet_id, recipient, manifest_blob, subject, epoch_id, lease_id, operation_key)
        ):
            raise ValueError("invalid mailbox publish arguments")
        with self._publish_lock:
            self.projection.replay()
            # Idempotent check on already published packet.
            existing = self.projection.conn.execute(
                """SELECT packet_id, published_seq, notification_key, recipient, manifest_blob, subject
                   FROM auth_mailbox_packets WHERE task=?""",
                (task,),
            ).fetchone()
            if existing is not None:
                if existing[0] == packet_id:
                    if (
                        existing[3] != recipient
                        or existing[4] != manifest_blob
                        or existing[5] != subject
                    ):
                        raise ValueError("mutated packet replay rejected")
                    return PublishOutcome(
                        "PUBLISHED",
                        packet_id=existing[0],
                        sequence=int(existing[1]),
                        notification_key=existing[2],
                    )
                return PublishOutcome("HOLD_ALREADY_PUBLISHED", reason="different packet already committed")

            try:
                lease = self.leases.validate_lease(lease_id, incarnation=incarnation, connected=True)
                if lease["task"] != task or lease["epoch_id"] != epoch_id:
                    raise FenceViolationError(
                        f"lease '{lease_id}' bound to ({lease['task']}, {lease['epoch_id']}), not ({task}, {epoch_id})"
                    )
                self.projection.validate_fence(
                    incarnation=incarnation,
                    epoch_id=epoch_id,
                    task=task,
                    principal=recipient,
                )
            except (FenceViolationError, RevokedAuthorityError, LeaseExpiredError) as exc:
                return PublishOutcome("HOLD_AUTHORITY", reason=str(exc))

            ambiguous_dep = self.projection.conn.execute(
                """SELECT operation_key FROM auth_reservations
                   WHERE task=? AND epoch_id=? AND dependency_class='DEPENDENT'
                     AND state IN ('CLAIMED', 'UNKNOWN_EFFECT')
                   LIMIT 1""",
                (task, epoch_id),
            ).fetchone()
            if ambiguous_dep is not None:
                return PublishOutcome(
                    "HOLD_DEPENDENT_AMBIGUITY",
                    reason=f"unresolved dependent reservation '{ambiguous_dep[0]}' blocks publication",
                )

            contract = self.projection.get_contract(task)
            if contract is None:
                return PublishOutcome("HOLD_CONTRACT", reason="missing contract")
            if self.projection.is_revoked("release", contract["release"]):
                return PublishOutcome("HOLD_TRUST", reason="release revoked")
            if self.projection.trust_revision() != expected_trust_revision:
                return PublishOutcome("HOLD_TRUST_DRIFT", reason="trust revision changed")
            if contract["contract_version"] != expected_contract_version:
                return PublishOutcome("HOLD_CONTRACT_DRIFT", reason="contract version changed")
            if contract["plan_version"] != expected_plan_version:
                return PublishOutcome("HOLD_PLAN_DRIFT", reason="plan version changed")

            frontier = self.evidence.frontier(task, subject)
            if frontier.evidence_revision != expected_evidence_revision:
                return PublishOutcome("HOLD_EVIDENCE_DRIFT", reason="evidence revision advanced")
            if frontier.has_untriaged:
                return PublishOutcome("HOLD_EVIDENCE_FRONTIER", reason="untriaged evidence open")
            if frontier.open_contradictions or frontier.confirmed_contradictions:
                return PublishOutcome("HOLD_CONTRADICTION", reason="contradiction blocks subject")
            if not verdict_covered:
                return PublishOutcome("HOLD_COVERAGE", reason="mandatory criteria uncovered")
            if target_status != "MATCHED_AT_OBSERVATION":
                return PublishOutcome("HOLD_TARGET", reason=f"target status {target_status}")

            now_wall = self.leases.clock.read().wall_s
            if type(access_until_s) is not int or access_until_s <= now_wall:
                return PublishOutcome("HOLD_ACCESS_WINDOW", reason="access window already expired")

            notification_key = hashlib.sha256(
                f"forgeproof.notice.v1\0{task}\0{packet_id}".encode("utf-8")
            ).hexdigest()
            entry = self.journal.append(
                "MAILBOX_PUBLISHED",
                task,
                operation_key,
                {
                    "packet_id": packet_id,
                    "recipient": recipient,
                    "manifest_blob": manifest_blob,
                    "subject": subject,
                    "access_until_s": access_until_s,
                    "notification_key": notification_key,
                    "trust_revision": expected_trust_revision,
                    "contract_version": expected_contract_version,
                    "plan_version": expected_plan_version,
                    "evidence_revision": expected_evidence_revision,
                },
                fence=f"inc:{incarnation}",
                payload_digests=(manifest_blob,),
                incarnation=incarnation,
            )
            self.projection.replay()
            return PublishOutcome(
                "PUBLISHED",
                packet_id=packet_id,
                sequence=entry.sequence,
                notification_key=notification_key,
            )

    def withdraw(
        self,
        *,
        task: str,
        packet_id: str,
        reason: str,
        operation_key: str,
    ) -> int:
        """Create exactly one withdrawal event while preserving publication history."""
        if any(type(v) is not str or not v for v in (task, packet_id, reason, operation_key)):
            raise ValueError("invalid withdrawal arguments")
        with self._publish_lock:
            self.projection.replay()
            row = self.projection.conn.execute(
                "SELECT packet_id, withdrawn FROM auth_mailbox_packets WHERE task=?",
                (task,),
            ).fetchone()
            if row is None or row[0] != packet_id:
                raise LookupError("packet not found")
            if row[1] == 1:
                # Already withdrawn: idempotent no-op returning last withdrawal seq.
                entries = [
                    e
                    for e in self.journal.read_entries()
                    if e.event_type == "MAILBOX_WITHDRAWN"
                    and e.entity == task
                    and e.body.get("packet_id") == packet_id
                ]
                return entries[0].sequence
            entry = self.journal.append(
                "MAILBOX_WITHDRAWN",
                task,
                operation_key,
                {"packet_id": packet_id, "reason": reason},
            )
            self.projection.replay()
            return entry.sequence
