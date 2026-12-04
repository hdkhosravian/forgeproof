"""Deterministic journal/projector and mailbox recovery drills (T050: AT-N03, AT-F02, AT-F05, AT-F14)."""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger, intake_signing_bytes
from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import (
    AuthorityProjection,
    FenceViolationError,
    RevokedAuthorityError,
)
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt, sign_enrollment_request
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.acl import ScopedObjectStore
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.inventory import StorageInventory


@dataclass(frozen=True)
class RecoveryDrillResult:
    at_n03_stale_incarnation_blocked: bool
    at_n03_revoked_release_blocked: bool
    at_f02_spent_reservation_preserved: bool
    at_f05_post_revoke_read_blocked: bool
    at_f05_single_notification_key: bool
    at_f14_contradiction_hold_survived: bool
    at_f14_witness_ahead_froze_domain: bool
    restored_incarnation: int
    at_f05_single_withdrawal: bool = False
    at_f14_frozen_domain_blocks_protected_ops: bool = False
    store_positions: tuple[tuple[str, int], ...] = ()  # (name, value) pairs so the drill is repeatable


_CUSTODIAN_SEED = bytes([11]) * 32  # drill-only fixed seeds keep the run repeatable; never real keys
_VERIFIER_SEED = bytes([12]) * 32


def _live_acl(blob_store, projection, manifest_bytes, recipient):
    """A real scoped ACL (not allow-all): the recipient holds the manifest's view only while it is granted."""
    acl = ScopedObjectStore(blob_store, projection)
    digest = acl.register_object(manifest_bytes, classification="internal", required_views={"packet:view"})
    acl.set_principal_access(recipient, classification="internal", views={"packet:view"})
    return acl.acl_check_for([digest])


def run_recovery_drill(work_dir: str | Path) -> RecoveryDrillResult:
    """Execute T050 recovery drills through the authoritative service and read entry points."""
    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)
    blob_store = BlobStore(root / "blobs")
    now = [1000.0]
    clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=0.0)
    journal = AuthorityJournal(
        root / "journal" / "authority.log",
        root / "witness" / "highwater.json",
        blob_store,
        domain_id="drill",
        clock=lambda: now[0],
    )
    db_path = root / "projection.sqlite"
    stale_backup = root / "projection.stale.sqlite"
    projection = AuthorityProjection(db_path, journal)
    leases = LeaseManager(journal, projection, clock)
    trust = TrustCustodian(journal, projection, require_authenticated_custodian=True)
    evidence = EvidenceLedger(journal, projection, trust=trust)
    mailbox = JournaledMailbox(journal, projection, leases, evidence, trust=trust)
    reservations = ReservationLedger(journal, projection, pool_limits={"provider_slots": 1})

    # Step 1: Mint incarnation 1, enroll custody, admit two tasks (task-pub and task-contra), issue leases.
    journal.mint_incarnation("inc-1", reason="initial")
    custodian_pub = ed25519_public_key_from_private(_CUSTODIAN_SEED)
    verifier_pub = ed25519_public_key_from_private(_VERIFIER_SEED)
    trust.enroll_key(custodian_id="drill-custodian", key_id="drill-custodian", role="custodian",
                     public_key=custodian_pub, operation_key="enroll:custodian", bootstrap_root_custodian=True)
    trust.enroll_key(custodian_id="drill-custodian", key_id="verifier-1", role="verifier", public_key=verifier_pub,
                     operation_key="enroll:verifier-1",
                     custodian_signature=sign_enrollment_request(
                         _CUSTODIAN_SEED, custodian_id="drill-custodian", key_id="verifier-1", role="verifier",
                         public_key=verifier_pub))
    receipt_body = {"task": "task-pub", "subject": "subj-green", "criterion": "c1", "outcome": "PASS"}
    green_receipt = trust.witness_receipt(
        WitnessedReceipt("rcpt-green", "verifier-1", receipt_body,
                         ed25519_sign(_VERIFIER_SEED, b"forgeproof.receipt.v1\x00" + canonical_json(receipt_body))),
        operation_key="witness:rcpt-green",
    )
    journal.append(
        "CONTRACT_ADMITTED",
        "task-pub",
        "admit:task-pub",
        {
            "repository": "repo/demo",
            "principal": "reviewer-1",
            "release": "rel-1",
            "epoch_id": "epoch-pub",
            "deadline": 2000,
            "scope": ["src/app.py"],
            "criteria": ["c1"],
        },
        incarnation=1,
    )
    journal.append(
        "CONTRACT_ADMITTED",
        "task-contra",
        "admit:task-contra",
        {
            "repository": "repo/demo",
            "principal": "reviewer-1",
            "release": "rel-1",
            "epoch_id": "epoch-contra",
            "deadline": 2000,
            "scope": ["src/app.py"],
            "criteria": ["c1"],
        },
        incarnation=1,
    )
    projection.replay()
    leases.issue_lease(
        lease_id="lease-pub",
        task="task-pub",
        epoch_id="epoch-pub",
        workload="worker-1",
        incarnation=1,
        generation=1,
        request_deadline_s=2000,
        lease_deadline_s=1500,
        operation_key="lease:pub",
    )
    leases.issue_lease(
        lease_id="lease-contra",
        task="task-contra",
        epoch_id="epoch-contra",
        workload="worker-1",
        incarnation=1,
        generation=1,
        request_deadline_s=2000,
        lease_deadline_s=1500,
        operation_key="lease:contra",
    )

    manifest_blob = blob_store.seal(blob_store.stage(b'{"packet":"pkt-1"}'))
    pub = mailbox.publish(
        task="task-pub",
        packet_id="pkt-1",
        recipient="reviewer-1",
        manifest_blob=manifest_blob,
        subject="subj-green",
        expected_trust_revision=projection.trust_revision(),
        expected_contract_version=1,
        expected_plan_version=1,
        expected_evidence_revision=0,
        epoch_id="epoch-pub",
        incarnation=1,
        lease_id="lease-pub",
        target_status="MATCHED_AT_OBSERVATION",
        access_until_s=3000,
        operation_key="pub:pkt-1",
        receipts=(green_receipt,),
    )
    assert pub.status == "PUBLISHED", pub

    # Snapshot stale SQLite BEFORE revocation, spent reservation, and contradiction.
    projection.close()
    shutil.copy2(db_path, stale_backup)
    projection = AuthorityProjection(db_path, journal)
    leases = LeaseManager(journal, projection, clock)
    trust = TrustCustodian(journal, projection, require_authenticated_custodian=True)
    evidence = EvidenceLedger(journal, projection, trust=trust)
    mailbox = JournaledMailbox(journal, projection, leases, evidence, trust=trust)
    reservations = ReservationLedger(journal, projection, pool_limits={"provider_slots": 1})

    # Step 2: Spend final reservation slot (AT-F02), withdraw & revoke (AT-F05/AT-N03), record contradiction (AT-F14).
    reservations.prepare(
        effect_key="eff-last-slot",
        task="task-contra",
        epoch_id="epoch-contra",
        incarnation=1,
        budget_pool="provider_slots",
        amount=1,
        destination="fake-provider",
        payload={"prompt": "fix"},
    )
    contra_blob = blob_store.seal(blob_store.stage(b'{"counterexample":"repro"}'))
    evidence.intake(
        task="task-contra",
        diagnostic_id="diag-1",
        subject="subj-contra",
        criterion="c1",
        kind="contradiction",
        payload_digest=contra_blob,
        signer="verifier-1",
        operation_key="ev:diag-1",
        signature=ed25519_sign(_VERIFIER_SEED, intake_signing_bytes(
            task="task-contra", diagnostic_id="diag-1", subject="subj-contra", criterion="c1",
            kind="contradiction", payload_digest=contra_blob, signer="verifier-1")),
    )
    evidence.triage(
        task="task-contra",
        diagnostic_id="diag-1",
        disposition="CONTRADICTION_PENDING",
        reason="credible counterexample",
        operation_key="triage:diag-1",
    )
    # Post-publish revocation journals one withdrawal for the published packet.
    mailbox.revoke_authority(
        scope_type="release", target_id="rel-1", reason="revoked release", operation_key="revoke:rel-1"
    )
    projection.close()

    # Step 3: Restore STALE projection DB, mint incarnation 2, replay, verify every boundary!
    shutil.copy2(stale_backup, db_path)
    journal.mint_incarnation("inc-2", reason="restore-recovery")
    restored_proj = AuthorityProjection(db_path, journal)
    inventory = StorageInventory(journal, blob_store)
    inv_report = inventory.verify_replay_roots()
    assert not inv_report.missing_roots
    restored_proj.replay(verify_payloads=True)

    restored_leases = LeaseManager(journal, restored_proj, clock)
    restored_trust = TrustCustodian(journal, restored_proj, require_authenticated_custodian=True)
    restored_evidence = EvidenceLedger(journal, restored_proj, trust=restored_trust)
    restored_mailbox = JournaledMailbox(journal, restored_proj, restored_leases, restored_evidence, trust=restored_trust)
    restored_res = ReservationLedger(journal, restored_proj, pool_limits={"provider_slots": 1})
    reader = FencedMailboxReader(
        journal, restored_proj, blob_store, clock=lambda: now[0],
        acl_check=_live_acl(blob_store, restored_proj, b'{"packet":"pkt-1"}', "reviewer-1"),
    )

    # AT-N03: Stale incarnation 1 rejected at boundary.
    stale_inc_blocked = False
    try:
        restored_proj.validate_fence(incarnation=1, epoch_id="epoch-contra", task="task-contra")
    except FenceViolationError:
        stale_inc_blocked = True

    # AT-N03: Revoked release rejected even with live incarnation 2.
    revoked_rel_blocked = False
    try:
        restored_proj.validate_fence(incarnation=2, release="rel-1")
    except RevokedAuthorityError:
        revoked_rel_blocked = True

    # AT-F02: Final slot remains spent after stale restore -> new reservation fails!
    # Admit fresh task on clean release to ensure failure is purely capacity exhaustion.
    journal.append(
        "CONTRACT_ADMITTED",
        "task-new",
        "admit:task-new",
        {
            "repository": "repo/demo",
            "principal": "reviewer-1",
            "release": "rel-2",
            "epoch_id": "epoch-new",
            "deadline": 2000,
            "scope": ["src/app.py"],
            "criteria": ["c1"],
        },
        incarnation=2,
    )
    restored_proj.replay()
    spent_preserved = False
    try:
        restored_res.prepare(
            effect_key="eff-race-2",
            task="task-new",
            epoch_id="epoch-new",
            incarnation=2,
            budget_pool="provider_slots",
            amount=1,
            destination="fake-provider",
            payload={"prompt": "second"},
        )
    except CapacityExceededError:
        spent_preserved = True

    # AT-F05: Post-revoke read denied; replayed publish keeps single notification key.
    read_blocked = False
    try:
        reader.read_packet(task="task-pub", recipient="reviewer-1")
    except PacketReadDeniedError:
        read_blocked = True

    pub_replay = restored_mailbox.publish(
        task="task-pub",
        packet_id="pkt-1",
        recipient="reviewer-1",
        manifest_blob=manifest_blob,
        subject="subj-green",
        expected_trust_revision=restored_proj.trust_revision(),
        expected_contract_version=1,
        expected_plan_version=1,
        expected_evidence_revision=0,
        epoch_id="epoch-pub",
        incarnation=2,
        lease_id="lease-pub",
        target_status="MATCHED_AT_OBSERVATION",
        access_until_s=3000,
        operation_key="pub:pkt-1",
    )
    single_notice = pub_replay.notification_key == pub.notification_key
    withdrawals = [e for e in journal.read_entries() if e.event_type == "MAILBOX_WITHDRAWN"]
    single_withdrawal = len(withdrawals) == 1 and restored_mailbox.reconcile_withdrawals() == ()

    # AT-F14: Contradiction survived stale projection restore & blocks subject!
    frontier = restored_evidence.frontier("task-contra", "subj-contra")
    contra_survived = frontier.blocks_subject and "diag-1" in frontier.open_contradictions
    restored_proj.close()
    head_before_loss = len(journal.read_entries())
    witness_before_loss = journal.witness.read().sequence

    # AT-F14 (tail loss): Truncate journal while witness stays ahead -> domain freezes!
    journal_lines = (root / "journal" / "authority.log").read_bytes().splitlines(keepends=True)
    (root / "journal" / "authority.log").write_bytes(b"".join(journal_lines[:-1]))
    truncated_journal = AuthorityJournal(
        root / "journal" / "authority.log",
        root / "witness" / "highwater.json",
        blob_store,
        domain_id="drill",
        clock=lambda: now[0],
    )
    witness_ahead_froze = False
    try:
        truncated_journal.verify_continuity()
    except AuthorityFrozenError:
        witness_ahead_froze = True

    # Every protected entry point must stay closed while the acknowledged tail is missing.
    frozen_proj = AuthorityProjection(db_path, truncated_journal)
    frozen_reader = FencedMailboxReader(
        truncated_journal, frozen_proj, blob_store, clock=lambda: now[0],
        acl_check=_live_acl(blob_store, frozen_proj, b'{"packet":"pkt-1"}', "reviewer-1"),
    )
    blocked = 0
    for protected_call in (
        lambda: frozen_proj.validate_fence(incarnation=2, epoch_id="epoch-new", task="task-new"),
        lambda: frozen_reader.read_packet(task="task-pub", recipient="reviewer-1"),
        lambda: truncated_journal.append("PROBE", "task-new", "probe-after-loss", {}),
    ):
        try:
            protected_call()
        except AuthorityFrozenError:
            blocked += 1
    frozen_proj_applied = frozen_proj.applied_sequence()
    frozen_proj.close()

    return RecoveryDrillResult(
        at_n03_stale_incarnation_blocked=stale_inc_blocked,
        at_n03_revoked_release_blocked=revoked_rel_blocked,
        at_f02_spent_reservation_preserved=spent_preserved,
        at_f05_post_revoke_read_blocked=read_blocked,
        at_f05_single_notification_key=single_notice,
        at_f14_contradiction_hold_survived=contra_survived,
        at_f14_witness_ahead_froze_domain=witness_ahead_froze,
        restored_incarnation=2,
        at_f05_single_withdrawal=single_withdrawal,
        at_f14_frozen_domain_blocks_protected_ops=blocked == 3,
        store_positions=(
            ("clock_s", int(now[0])),
            ("journal_head_before_loss", head_before_loss),
            ("witness_sequence", witness_before_loss),
            ("journal_head_after_loss", head_before_loss - 1),
            ("projection_applied_seq", frozen_proj_applied),
        ),
    )
