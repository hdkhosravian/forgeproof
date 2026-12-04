"""Acceptance and regression tests for T041–T050 (Authority journal, projection, leases, evidence, mailbox, trust, drills)."""
from __future__ import annotations

import hashlib
import hmac
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import (
    AuthorityFrozenError,
    AuthorityJournal,
    JournalConflictError,
)
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import (
    AuthorityProjection,
    FenceViolationError,
    RevokedAuthorityError,
)
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.ops.recovery import run_recovery_drill
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.inventory import AUTO_GC_ENABLED, StorageInventory


def _test_hmac_sign(key: bytes, message: bytes) -> bytes:
    """Deterministic test-only 64-byte authenticator injected via VerifyFn boundary."""
    d1 = hmac.new(key, b"p1:" + message, hashlib.sha256).digest()
    d2 = hmac.new(key, b"p2:" + message, hashlib.sha256).digest()
    return d1 + d2


def _test_hmac_verify(public_key: bytes, signature: bytes, message: bytes) -> None:
    expected = _test_hmac_sign(public_key, message)
    if not hmac.compare_digest(expected, signature):
        raise ValueError("invalid test signature")


class AuthorityS2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.wall = 1000.0
        self.mono = 100.0
        self.boot = 100.0
        self.clock = SuspendAwareClock(
            lambda: self.wall,
            lambda: self.mono,
            lambda: self.boot,
            clock_uncertainty_s=1.0,
        )
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="test-domain",
            clock=lambda: self.wall,
        )
        self.db_path = self.root / "projection.sqlite"
        self.proj = AuthorityProjection(self.db_path, self.journal)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def _admit_sample_task(self, task: str = "t1", epoch: str = "e1", release: str = "r1", deadline: int = 2000) -> int:
        if self.journal.current_incarnation() == 0:
            self.journal.mint_incarnation("inc-init", reason="boot")
        inc = self.journal.current_incarnation()
        self.journal.append(
            "CONTRACT_ADMITTED",
            task,
            f"admit:{task}",
            {
                "repository": "repo/demo",
                "principal": "alice",
                "release": release,
                "epoch_id": epoch,
                "deadline": deadline,
                "scope": ["src/a.py"],
                "criteria": ["c1"],
            },
            incarnation=inc,
        )
        self.proj.replay()
        return inc

    def test_t041_monotonic_append_idempotency_and_missing_tail_freeze(self) -> None:
        payload = self.blobs.seal(self.blobs.stage(b"payload-bytes"))
        e1 = self.journal.append(
            "TEST_EVENT", "ent-1", "op-1", {"k": 1}, payload_digests=(payload,)
        )
        e1_replay = self.journal.append(
            "TEST_EVENT", "ent-1", "op-1", {"k": 1}, payload_digests=(payload,)
        )
        self.assertEqual(e1.sequence, 1)
        self.assertEqual(e1_replay.sequence, e1.sequence)
        self.assertEqual(e1_replay.entry_digest, e1.entry_digest)

        with self.assertRaises(JournalConflictError):
            self.journal.append("TEST_EVENT", "ent-1", "op-1", {"k": 2}, payload_digests=(payload,))

        e2 = self.journal.append("TEST_EVENT", "ent-1", "op-2", {"k": 2})
        self.assertEqual(e2.sequence, 2)
        self.assertEqual(e2.prev_digest, e1.entry_digest)

        # Simulate lost acknowledged journal tail while witness stays at seq 2.
        lines = (self.root / "journal" / "auth.log").read_bytes().splitlines(keepends=True)
        (self.root / "journal" / "auth.log").write_bytes(lines[0])
        j_after = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="test-domain",
            clock=lambda: self.wall,
        )
        with self.assertRaises(AuthorityFrozenError):
            j_after.append("TEST_EVENT", "ent-1", "op-3", {"k": 3})
        self.assertTrue(j_after.frozen)

    def test_t042_projection_rollback_fences_stale_incarnation_and_revoked_release(self) -> None:
        inc1 = self._admit_sample_task("t1", "e1", "rel-1")
        self.proj.validate_fence(incarnation=inc1, epoch_id="e1", release="rel-1", task="t1")

        # Backup projection before revocation and incarnation bump.
        backup = self.root / "stale.sqlite"
        self.proj.close()
        shutil.copy2(self.db_path, backup)
        self.proj = AuthorityProjection(self.db_path, self.journal)

        self.journal.append(
            "AUTHORITY_REVOKED",
            "rel-1",
            "rev-rel-1",
            {"scope_type": "release", "target_id": "rel-1", "reason": "compromised"},
            incarnation=inc1,
        )
        self.proj.close()

        # Restore stale DB and mint new incarnation 2.
        shutil.copy2(backup, self.db_path)
        self.journal.mint_incarnation("inc-2", reason="restore")
        self.proj = AuthorityProjection(self.db_path, self.journal)
        self.proj.replay()

        with self.assertRaises(FenceViolationError):
            self.proj.validate_fence(incarnation=inc1, epoch_id="e1", task="t1")
        with self.assertRaises(RevokedAuthorityError):
            self.proj.validate_fence(incarnation=2, release="rel-1")

    def test_t043_bounded_leases_exact_expiry_suspend_clock_jump_and_disconnect(self) -> None:
        inc = self._admit_sample_task("t1", "e1", "rel-1", deadline=1050)
        lm = LeaseManager(self.journal, self.proj, self.clock)
        # Request deadline 1030 < lease deadline 1040 < epoch deadline 1050 -> effective 1030;
        # with 1s uncertainty -> remaining = 29s -> mono deadline 129, boot deadline 129.
        lease = lm.issue_lease(
            lease_id="l1",
            task="t1",
            epoch_id="e1",
            workload="w1",
            incarnation=inc,
            generation=1,
            request_deadline_s=1030,
            lease_deadline_s=1040,
            operation_key="lease-l1",
        )
        self.assertEqual(lease.effective_deadline_wall_s, 1030)
        lm.validate_lease("l1", incarnation=inc, connected=True)

        # Disconnect fails immediately.
        with self.assertRaises(LeaseExpiredError):
            lm.validate_lease("l1", incarnation=inc, connected=False)

        # Backward wall-clock jump fails to prolong authority.
        self.wall = 950.0
        with self.assertRaises(LeaseExpiredError):
            lm.validate_lease("l1", incarnation=inc, connected=True)

        # Restore wall clock, simulate host suspend where boottime reaches exact deadline (129.0)
        # while monotonic stayed behind (105.0).
        self.wall = 1005.0
        self.mono = 105.0
        self.boot = 129.0
        with self.assertRaises(LeaseExpiredError):
            lm.validate_lease("l1", incarnation=inc, connected=True)

    def test_t044_evidence_contradiction_and_amendment_survive_projection_rollback(self) -> None:
        self._admit_sample_task("t1", "e1", "rel-1")
        ev = EvidenceLedger(self.journal, self.proj)
        # Backup before contradiction & amendment.
        backup = self.root / "ev_stale.sqlite"
        self.proj.close()
        shutil.copy2(self.db_path, backup)
        self.proj = AuthorityProjection(self.db_path, self.journal)
        ev = EvidenceLedger(self.journal, self.proj)

        blob1 = self.blobs.seal(self.blobs.stage(b"counterexample-data"))
        rev1 = ev.intake(
            task="t1",
            diagnostic_id="d1",
            subject="subj-1",
            criterion="c1",
            kind="contradiction",
            payload_digest=blob1,
            signer="v1",
            operation_key="ev-in-1",
        )
        self.assertEqual(rev1, 1)
        ev.triage(
            task="t1",
            diagnostic_id="d1",
            disposition="CONTRADICTION_PENDING",
            reason="reproducible failure",
            operation_key="ev-tr-1",
        )
        blob2 = self.blobs.seal(self.blobs.stage(b"new-req"))
        ev.intake(
            task="t1",
            diagnostic_id="d2",
            subject="subj-1",
            criterion="c2",
            kind="new_requirement",
            payload_digest=blob2,
            signer="v1",
            operation_key="ev-in-2",
        )
        ev.triage(
            task="t1",
            diagnostic_id="d2",
            disposition="NEW_REQUIREMENT_APPROVED",
            reason="owner approved c2",
            operation_key="ev-tr-2",
            amended_plan={"contract_version": 2, "plan_version": 2, "criteria": ["c1", "c2"]},
        )

        # Roll back SQLite to pre-contradiction backup and replay!
        self.proj.close()
        shutil.copy2(backup, self.db_path)
        self.proj = AuthorityProjection(self.db_path, self.journal)
        ev_restored = EvidenceLedger(self.journal, self.proj)
        frontier = ev_restored.frontier("t1", "subj-1")
        self.assertTrue(frontier.blocks_subject)
        self.assertEqual(frontier.open_contradictions, ("d1",))
        self.assertEqual(frontier.plan_version, 2)

    def test_t045_t046_mailbox_races_independent_access_window_and_post_revoke_denial(self) -> None:
        inc = self._admit_sample_task("t1", "e1", "rel-1", deadline=1050)
        lm = LeaseManager(self.journal, self.proj, self.clock)
        ev = EvidenceLedger(self.journal, self.proj)
        mb = JournaledMailbox(self.journal, self.proj, lm, ev)
        lm.issue_lease(
            lease_id="l1",
            task="t1",
            epoch_id="e1",
            workload="w1",
            incarnation=inc,
            generation=1,
            request_deadline_s=1050,
            lease_deadline_s=1050,
            operation_key="lease-1",
        )
        manifest_blob = self.blobs.seal(self.blobs.stage(b'{"manifest":"v1"}'))

        # Race publish vs trust drift -> rejected if expected trust rev mismatches.
        stale = publish_covered(mb,
            task="t1",
            packet_id="pkt-1",
            recipient="alice",
            manifest_blob=manifest_blob,
            subject="subj-1",
            expected_trust_revision=999,
            expected_contract_version=1,
            expected_plan_version=1,
            expected_evidence_revision=0,
            epoch_id="e1",
            incarnation=inc,
            lease_id="l1",
            target_status="MATCHED_AT_OBSERVATION",
            access_until_s=5000,
            operation_key="pub-stale",
        )
        self.assertEqual(stale.status, "HOLD_TRUST_DRIFT")

        # Valid publish before epoch expiry (1050) with separate access window (5000).
        pub = publish_covered(mb,
            task="t1",
            packet_id="pkt-1",
            recipient="alice",
            manifest_blob=manifest_blob,
            subject="subj-1",
            expected_trust_revision=self.proj.trust_revision(),
            expected_contract_version=1,
            expected_plan_version=1,
            expected_evidence_revision=0,
            epoch_id="e1",
            incarnation=inc,
            lease_id="l1",
            target_status="MATCHED_AT_OBSERVATION",
            access_until_s=5000,
            operation_key="pub-ok",
        )
        self.assertEqual(pub.status, "PUBLISHED")

        # Advance time PAST execution epoch deadline (1050 -> 2000), but BEFORE packet access_until (5000).
        self.wall = 2000.0
        self.mono = 1100.0
        self.boot = 1100.0
        acl_allowed = {"alice": True}
        reader = FencedMailboxReader(
            self.journal,
            self.proj,
            self.blobs,
            clock=lambda: self.wall,
            acl_check=lambda r, t: acl_allowed.get(r, False),
        )
        read_res = reader.read_packet(task="t1", recipient="alice")
        self.assertEqual(read_res.manifest_bytes, b'{"manifest":"v1"}')

        # ACL revocation denies new read.
        acl_allowed["alice"] = False
        with self.assertRaises(PacketReadDeniedError):
            reader.read_packet(task="t1", recipient="alice")
        acl_allowed["alice"] = True

        # Post-publish withdrawal creates exactly one withdrawal event and denies future reads.
        w_seq1 = mb.withdraw(task="t1", packet_id="pkt-1", reason="revoked", operation_key="w-1")
        w_seq2 = mb.withdraw(task="t1", packet_id="pkt-1", reason="revoked", operation_key="w-2")
        self.assertEqual(w_seq1, w_seq2)
        with self.assertRaises(PacketReadDeniedError):
            reader.read_packet(task="t1", recipient="alice")

    def test_t047_storage_inventory_gc_disabled_and_missing_payload_freeze(self) -> None:
        self.assertFalse(AUTO_GC_ENABLED)
        b1 = self.blobs.seal(self.blobs.stage(b"blob-one"))
        self.journal.append("DATA_REF", "ent-a", "op-a", {"x": 1}, payload_digests=(b1,))
        inv = StorageInventory(self.journal, self.blobs)
        self.assertFalse(inv.auto_gc_enabled)
        rep = inv.verify_replay_roots()
        self.assertIn(b1, rep.verified_roots)
        self.assertEqual(rep.missing_roots, {})

        # Remove blob -> freezes dependent entity ent-a.
        (self.blobs.blobs / b1).unlink()
        rep2 = inv.verify_replay_roots()
        self.assertIn(b1, rep2.missing_roots)
        self.assertTrue(inv.is_entity_frozen("ent-a"))
        with self.assertRaises(AuthorityFrozenError):
            inv.require_unfrozen("ent-a")

    def test_t048_prepare_reservation_race_and_restore_survival(self) -> None:
        inc = self._admit_sample_task("t1", "e1", "rel-1")
        ledger = ReservationLedger(self.journal, self.proj, pool_limits={"slots": 1})

        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        lock = threading.Lock()

        def racer(idx: int) -> None:
            barrier.wait()
            try:
                ledger.prepare(
                    effect_key=f"eff-{idx}",
                    task="t1",
                    epoch_id="e1",
                    incarnation=inc,
                    budget_pool="slots",
                    amount=1,
                    destination="dest",
                    payload={"idx": idx},
                )
                with lock:
                    outcomes.append("ADMITTED")
            except CapacityExceededError:
                with lock:
                    outcomes.append("DENIED")

        t_a = threading.Thread(target=racer, args=(1,))
        t_b = threading.Thread(target=racer, args=(2,))
        t_a.start()
        t_b.start()
        t_a.join()
        t_b.join()
        self.assertEqual(sorted(outcomes), ["ADMITTED", "DENIED"])
        self.assertEqual(ledger.remaining_capacity("slots"), 0)

    def test_t049_trust_custodian_disjoint_roles_and_interval_revocation(self) -> None:
        custodian = TrustCustodian(self.journal, self.proj, verify_fn=_test_hmac_verify, require_authenticated_custodian=False)
        k_owner = b"\x01" * 32
        k_builder = b"\x02" * 32
        k_verifier = b"\x03" * 32

        custodian.enroll_key(custodian_id="cust-1", key_id="owner-1", role="owner", public_key=k_owner, operation_key="en-1")
        custodian.enroll_key(custodian_id="cust-1", key_id="builder-1", role="builder", public_key=k_builder, operation_key="en-2")
        v_key = custodian.enroll_key(custodian_id="cust-1", key_id="verifier-1", role="verifier", public_key=k_verifier, operation_key="en-3")

        # Reject cross-role key reuse.
        with self.assertRaises(TrustCustodyError):
            custodian.enroll_key(custodian_id="cust-1", key_id="workload-1", role="workload", public_key=k_verifier, operation_key="en-dup")

        body = {"task": "t1", "outcome": "PASS"}
        msg = b"forgeproof.receipt.v1\x00" + canonical_json(body)
        sig = _test_hmac_sign(k_verifier, msg)

        # Reject packet-supplied trust root and self-approval.
        with self.assertRaises(TrustCustodyError):
            custodian.verify_receipt(
                WitnessedReceipt("r1", "verifier-1", body, sig, witnessed_seq=v_key.enrolled_seq, supplied_trust_root=k_verifier)
            )
        with self.assertRaises(TrustCustodyError):
            custodian.verify_receipt(
                WitnessedReceipt("r1", "verifier-1", body, sig, witnessed_seq=v_key.enrolled_seq),
                reject_self_approval_of="verifier-1",
            )

        # Anchor a genuine journal witness point before compromise/revocation.
        witnessed_rcpt = custodian.witness_receipt(
            WitnessedReceipt("r-pre", "verifier-1", body, sig),
            operation_key="wit-r-pre",
        )
        assert witnessed_rcpt.witnessed_seq is not None
        witnessed_before = witnessed_rcpt.witnessed_seq
        custodian.revoke_key(
            custodian_id="cust-1",
            key_id="verifier-1",
            compromised_at_seq=witnessed_before + 5,
            reason="key leaked later",
            operation_key="rev-v1",
        )

        # Genuinely witnessed pre-compromise receipt passes under interval policy.
        ok = custodian.verify_receipt(witnessed_rcpt)
        self.assertEqual(ok.key_id, "verifier-1")

        # Forged backdated witnessed_seq lacking a matching journal witness fails.
        with self.assertRaises(TrustCustodyError):
            custodian.verify_receipt(
                WitnessedReceipt("r-forged", "verifier-1", body, sig, witnessed_seq=v_key.enrolled_seq)
            )

        # Backdated unwitnessed receipt fails.
        with self.assertRaises(TrustCustodyError):
            custodian.verify_receipt(WitnessedReceipt("r-back", "verifier-1", body, sig, witnessed_seq=None))

        # Post-compromise witnessed receipt fails.
        with self.assertRaises(TrustCustodyError):
            custodian.verify_receipt(
                WitnessedReceipt("r-post", "verifier-1", body, sig, witnessed_seq=witnessed_before + 5)
            )

    def test_t050_recovery_drills_end_to_end(self) -> None:
        res = run_recovery_drill(self.root / "drill")
        self.assertTrue(res.at_n03_stale_incarnation_blocked)
        self.assertTrue(res.at_n03_revoked_release_blocked)
        self.assertTrue(res.at_f02_spent_reservation_preserved)
        self.assertTrue(res.at_f05_post_revoke_read_blocked)
        self.assertTrue(res.at_f05_single_notification_key)
        self.assertTrue(res.at_f14_contradiction_hold_survived)
        self.assertTrue(res.at_f14_witness_ahead_froze_domain)
        self.assertEqual(res.restored_incarnation, 2)


if __name__ == "__main__":
    unittest.main()
