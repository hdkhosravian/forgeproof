"""Journal-ordered conditional mailbox publication and withdrawal (T045)."""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Callable, Sequence

from .evidence import EvidenceLedger
from .journal import AuthorityJournal
from .leases import LeaseExpiredError, LeaseManager
from .projection import AuthorityProjection, FenceViolationError, RevokedAuthorityError
from .trust import TrustCustodian, TrustCustodyError, WitnessedReceipt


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
        *,
        trust: TrustCustodian | None = None,
        target_observer: Callable[[str, str], str] | None = None,
        require_verified_evidence: bool = False,
    ):
        self.journal = journal
        self.projection = projection
        self.leases = leases
        self.evidence = evidence
        self.trust = trust
        self.target_observer = target_observer
        self.require_verified_evidence = require_verified_evidence
        self._publish_lock = threading.Lock()

    def _verify_receipt_coverage(
        self,
        *,
        task: str,
        subject: str,
        required_criteria: Sequence[str],
        receipts: Sequence[WitnessedReceipt] | None,
        build_record_digest: str | None,
    ) -> tuple[bool, str]:
        if self.trust is None:
            return False, "trust custodian unavailable for receipt verification"
        if not receipts:
            return False, "verified receipts required for publication"
        req = {c for c in required_criteria if isinstance(c, str) and c}
        if not req:
            return False, "mandatory criteria list is empty"
        covered: set[str] = set()
        for receipt in receipts:
            if not isinstance(receipt, WitnessedReceipt):
                return False, "malformed verification receipt"
            try:
                self.trust.verify_receipt(
                    receipt,
                    expected_role="verifier",
                    require_current_unrevoked=True,
                )
            except TrustCustodyError as exc:
                return False, f"receipt rejected: {exc}"
            body = receipt.body
            if body.get("subject") != subject:
                return False, "receipt subject mismatch"
            if "task" in body and body.get("task") != task:
                return False, "receipt task mismatch"
            if build_record_digest is not None and body.get("build_digest") != build_record_digest:
                return False, "receipt build digest mismatch"
            if body.get("outcome") != "PASS":
                continue
            criterion = body.get("criterion")
            if isinstance(criterion, str) and criterion in req:
                covered.add(criterion)
        missing = sorted(req - covered)
        if missing:
            return False, f"mandatory criteria uncovered: {missing}"
        return True, "ok"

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
        target_status: str | None = None,
        access_until_s: int,
        operation_key: str,
        verdict_covered: bool | None = None,
        receipts: Sequence[WitnessedReceipt] | None = None,
        required_criteria: Sequence[str] | None = None,
        build_record_digest: str | None = None,
    ) -> PublishOutcome:
        """Atomically compare trust, plan, frontier, epoch, verified receipts, and target before committing publish."""
        if any(
            type(v) is not str or not v
            for v in (task, packet_id, recipient, manifest_blob, subject, epoch_id, lease_id, operation_key)
        ):
            raise ValueError("invalid mailbox publish arguments")
        with self._publish_lock, self.journal.sequenced():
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

            # Derive coverage independently whenever trust/receipts/strict mode are configured.
            if self.require_verified_evidence or self.trust is not None or receipts is not None:
                criteria_list = (
                    list(required_criteria)
                    if required_criteria is not None
                    else (list(contract["criteria"]) if isinstance(contract["criteria"], list) else [])
                )
                covered_ok, cov_reason = self._verify_receipt_coverage(
                    task=task,
                    subject=subject,
                    required_criteria=criteria_list,
                    receipts=receipts,
                    build_record_digest=build_record_digest,
                )
                if not covered_ok:
                    return PublishOutcome("HOLD_COVERAGE", reason=cov_reason)
            elif verdict_covered is False:
                return PublishOutcome("HOLD_COVERAGE", reason="mandatory criteria uncovered")

            # Observe target via trusted observer when configured (ignoring caller-supplied target_status).
            if self.target_observer is not None:
                try:
                    observed_target = self.target_observer(task, subject)
                except Exception as exc:
                    return PublishOutcome("HOLD_TARGET", reason=f"target observation unavailable: {exc}")
            elif self.require_verified_evidence:
                return PublishOutcome("HOLD_TARGET", reason="trusted target observer unavailable")
            else:
                observed_target = target_status or "UNKNOWN"

            if observed_target != "MATCHED_AT_OBSERVATION":
                return PublishOutcome("HOLD_TARGET", reason=f"target status {observed_target}")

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
        with self._publish_lock, self.journal.sequenced():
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
