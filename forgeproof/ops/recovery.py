"""Deterministic journal/projector and mailbox recovery drills (T050: AT-N03, AT-F02, AT-F05, AT-F14)."""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import (
    AuthorityProjection,
    FenceViolationError,
    RevokedAuthorityError,
)
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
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
    evidence = EvidenceLedger(journal, projection)
    mailbox = JournaledMailbox(journal, projection, leases, evidence)
    reservations = ReservationLedger(journal, projection, pool_limits={"provider_slots": 1})

    # Step 1: Mint incarnation 1, admit two tasks (task-pub and task-contra), issue leases.
    journal.mint_incarnation("inc-1", reason="initial")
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
    )
    assert pub.status == "PUBLISHED"

    # Snapshot stale SQLite BEFORE revocation, spent reservation, and contradiction.
    projection.close()
    shutil.copy2(db_path, stale_backup)
    projection = AuthorityProjection(db_path, journal)
    leases = LeaseManager(journal, projection, clock)
    evidence = EvidenceLedger(journal, projection)
    mailbox = JournaledMailbox(journal, projection, leases, evidence)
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
    )
    evidence.triage(
        task="task-contra",
        diagnostic_id="diag-1",
        disposition="CONTRADICTION_PENDING",
        reason="credible counterexample",
        operation_key="triage:diag-1",
    )
    mailbox.withdraw(task="task-pub", packet_id="pkt-1", reason="post-publish revoke", operation_key="withdraw:pkt-1")
    journal.append(
        "AUTHORITY_REVOKED",
        "rel-1",
        "revoke:rel-1",
        {"scope_type": "release", "target_id": "rel-1", "reason": "revoked release"},
        incarnation=1,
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
    restored_evidence = EvidenceLedger(journal, restored_proj)
    restored_mailbox = JournaledMailbox(journal, restored_proj, restored_leases, restored_evidence)
    restored_res = ReservationLedger(journal, restored_proj, pool_limits={"provider_slots": 1})
    reader = FencedMailboxReader(
        journal, restored_proj, blob_store, clock=lambda: now[0], acl_check=lambda r, t: True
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

    # AT-F14: Contradiction survived stale projection restore & blocks subject!
    frontier = restored_evidence.frontier("task-contra", "subj-contra")
    contra_survived = frontier.blocks_subject and "diag-1" in frontier.open_contradictions
    restored_proj.close()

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

    return RecoveryDrillResult(
        at_n03_stale_incarnation_blocked=stale_inc_blocked,
        at_n03_revoked_release_blocked=revoked_rel_blocked,
        at_f02_spent_reservation_preserved=spent_preserved,
        at_f05_post_revoke_read_blocked=read_blocked,
        at_f05_single_notification_key=single_notice,
        at_f14_contradiction_hold_survived=contra_survived,
        at_f14_witness_ahead_froze_domain=witness_ahead_froze,
        restored_incarnation=2,
    )
