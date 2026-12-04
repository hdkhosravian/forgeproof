"""Regression tests from the T040-T050 audit: journal/witness, projection, leases, evidence,
mailbox, reads, inventory, reservations, trust custody and recovery drills."""
from __future__ import annotations

import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal, JournalConflictError
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.authority.trust import (
    TrustCustodian,
    TrustCustodyError,
    WitnessedReceipt,
    sign_enrollment_request,
)
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.acl import ScopedObjectStore
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.ops.recovery import run_recovery_drill
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.inventory import StorageInventory


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.t = [1000.0]
        self.clock = SuspendAwareClock(lambda: self.t[0], lambda: self.t[0], lambda: self.t[0], clock_uncertainty_s=1.0)
        self.journal = self.new_journal()
        self.proj = AuthorityProjection(self.root / "p.sqlite", self.journal)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.admit("t1", "e1", "rel-1")
        self.leases = LeaseManager(self.journal, self.proj, self.clock)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def new_journal(self) -> AuthorityJournal:
        return AuthorityJournal(
            self.root / "j" / "a.log", self.root / "w" / "hw.json", self.blobs,
            domain_id="d", clock=lambda: self.t[0],
        )

    def admit(self, task: str, epoch: str, release: str, deadline: int = 2000) -> None:
        self.journal.append(
            "CONTRACT_ADMITTED", task, f"admit:{task}",
            {"repository": "r", "principal": "alice", "release": release, "epoch_id": epoch,
             "deadline": deadline, "scope": ["a"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.proj.replay()

    def lease(self, lease_id="l1", task="t1", epoch="e1", op="lease-l1"):
        return self.leases.issue_lease(
            lease_id=lease_id, task=task, epoch_id=epoch, workload="w", incarnation=1, generation=1,
            request_deadline_s=1900, lease_deadline_s=1900, operation_key=op,
        )

    def seal(self, data: bytes) -> str:
        return self.blobs.seal(self.blobs.stage(data))


class JournalWitnessTests(Fixture):
    def test_torn_journal_witness_pair_freezes_then_recovery_quarantines_tail(self) -> None:
        def crash(_entry):
            raise RuntimeError("crash between journal fsync and witness advance")

        with self.assertRaises(RuntimeError):
            self.journal.append("E", "x", "torn-op", {"k": 1}, before_witness_hook=crash)
        # Unacknowledged entry must never be served as acknowledged: fresh instance freezes.
        fresh = self.new_journal()
        with self.assertRaises(AuthorityFrozenError):
            fresh.append("E", "x", "after", {"k": 2})
        with self.assertRaises(AuthorityFrozenError):
            fresh.read_entries()
        # Recovery mints an incarnation, quarantining (not destroying) the torn tail.
        recovered = self.new_journal()
        recovered.mint_incarnation("inc-2", reason="restore")
        quarantined = list((self.root / "j").glob("a.log.quarantine.*"))
        self.assertEqual(len(quarantined), 1)
        self.assertIn(b"torn-op", quarantined[0].read_bytes())
        self.assertFalse(any(e.operation_key == "torn-op" for e in recovered.read_entries()))
        again = recovered.append("E", "x", "torn-op", {"k": 1})  # the caller's retry is a new, witnessed entry
        self.assertEqual(recovered.witness.read().sequence, again.sequence)

    def test_partial_tail_quarantined_and_corrupt_acknowledged_line_freezes(self) -> None:
        self.journal.append("E", "x", "ok", {})
        log = self.root / "j" / "a.log"
        with open(log, "ab") as fh:
            fh.write(b'{"sequence":99,"trunc')
        self.new_journal().mint_incarnation("inc-2", reason="r")
        self.assertTrue(list((self.root / "j").glob("a.log.quarantine.partial.*")))
        # A corrupt line at or before the witness cannot be repaired: domain freezes.
        raw = log.read_bytes().splitlines(keepends=True)
        raw[1] = raw[1][:20] + b"#" + raw[1][21:]
        log.write_bytes(b"".join(raw))
        with self.assertRaises(AuthorityFrozenError):
            self.new_journal().verify_continuity()

    def test_unknown_interval_and_corrupt_witness_freeze(self) -> None:
        for i in range(3):
            self.journal.append("E", "x", f"op{i}", {})
        log = self.root / "j" / "a.log"
        lines = log.read_bytes().splitlines(keepends=True)
        del lines[2]  # interior interval removed: chain no longer links
        log.write_bytes(b"".join(lines))
        with self.assertRaises(AuthorityFrozenError):
            self.new_journal().verify_continuity()
        (self.root / "w" / "hw.json").write_bytes(b"not json")
        with self.assertRaises(AuthorityFrozenError):
            self.new_journal().verify_continuity()


class ProjectionTests(Fixture):
    def test_projection_from_other_lineage_is_refused(self) -> None:
        self.proj.close()
        other_root = self.root / "other"
        other_root.mkdir()
        oblobs = BlobStore(other_root / "b")
        oj = AuthorityJournal(other_root / "j" / "a.log", other_root / "w" / "hw.json", oblobs, domain_id="d", clock=lambda: 5.0)
        oj.mint_incarnation("inc-1", reason="other")  # seq 1
        oj.append("CONTRACT_ADMITTED", "tX", "admit:tX", {"repository": "r", "principal": "p", "release": "rel-X",
                  "epoch_id": "eX", "deadline": 9, "scope": [], "criteria": []}, incarnation=1)  # seq 2, same length as ours
        op = AuthorityProjection(other_root / "p.sqlite", oj)
        op.replay()
        op.close()
        shutil.copy2(other_root / "p.sqlite", self.root / "p.sqlite")
        self.proj = AuthorityProjection(self.root / "p.sqlite", self.journal)
        self.assertEqual(len(self.journal.read_entries()), 2)
        with self.assertRaises(AuthorityFrozenError):
            self.proj.replay()

    def test_replayed_raw_entries_cannot_revive_closed_lease_or_unrevoke_key(self) -> None:
        self.lease()
        self.leases.close_lease("l1", task="t1", status="completed", operation_key="close-l1")
        self.journal.append(
            "LEASE_ISSUED", "t1", "evil-reissue",
            {"lease_id": "l1", "epoch_id": "e1", "workload": "w", "incarnation": 1, "generation": 1,
             "issued_wall_s": 1000, "effective_deadline_wall_s": 1900, "monotonic_deadline_ms": 9_000_000,
             "boottime_deadline_ms": 9_000_000, "clock_uncertainty_ms": 0},
            incarnation=1,
        )
        self.proj.replay()
        with self.assertRaises(LeaseExpiredError):
            self.leases.validate_lease("l1", incarnation=1)
        # Re-admission of the same task/epoch cannot reset an amended plan or revive a fenced epoch.
        self.journal.append("EPOCH_CANCELED", "t1", "cancel", {"epoch_id": "e1"}, incarnation=1)
        self.journal.append(
            "CONTRACT_ADMITTED", "t1", "admit-again",
            {"repository": "r", "principal": "alice", "release": "rel-1", "epoch_id": "e1", "deadline": 5000,
             "scope": ["a"], "criteria": ["c1"]}, incarnation=1)
        self.proj.replay()
        self.assertEqual(self.proj.get_epoch("e1")["status"], "canceled")

    def test_effect_state_never_regresses(self) -> None:
        led = ReservationLedger(self.journal, self.proj, pool_limits={"s": 2})
        led.prepare(effect_key="eff", task="t1", epoch_id="e1", incarnation=1, budget_pool="s", amount=1,
                    destination="d", payload={})
        for op, et, extra in (("c1", "EFFECT_CLAIMED", {}), ("s1", "EFFECT_SETTLED", {"settlement": "APPLIED", "provider_id": "p"}),
                              ("c2", "EFFECT_CLAIMED", {}), ("s2", "EFFECT_SETTLED", {"settlement": "ABSENT"})):
            self.journal.append(et, "t1", op, {"effect_key": "eff", **extra}, incarnation=1)
        self.proj.replay()
        state = self.proj.conn.execute("SELECT state FROM auth_reservations WHERE operation_key='eff'").fetchone()[0]
        self.assertEqual(state, "APPLIED")
        self.assertEqual(led.remaining_capacity("s"), 1)  # APPLIED exposure stays charged


class LeaseTests(Fixture):
    def test_exact_expiry_on_each_clock(self) -> None:
        lease = self.lease()  # deadline 1900, uncertainty 1 -> remaining 899 -> mono/boot deadline 1899
        self.t[0] = 1898.0
        self.leases.validate_lease("l1", incarnation=1)
        self.t[0] = 1899.0  # exact wall (1900 - 1s uncertainty) and mono/boot deadline
        with self.assertRaises(LeaseExpiredError):
            self.leases.validate_lease("l1", incarnation=1)
        self.assertEqual(lease.effective_deadline_wall_s, 1900)
        # Wall rewound after the high-water mark never revives it.
        self.t[0] = 1000.0
        with self.assertRaises(LeaseExpiredError):
            self.leases.validate_lease("l1", incarnation=1)

    def test_lost_response_replay_returns_original_bounds_and_lease_id_is_never_reused(self) -> None:
        first = self.lease()
        self.t[0] = 1500.0
        again = self.lease()  # same operation key after a lost response
        self.assertEqual((again.issued_wall_s, again.monotonic_deadline_s), (first.issued_wall_s, first.monotonic_deadline_s))
        with self.assertRaises(JournalConflictError):
            self.leases.issue_lease(lease_id="other", task="t1", epoch_id="e1", workload="w", incarnation=1,
                                    generation=1, request_deadline_s=1900, lease_deadline_s=1900, operation_key="lease-l1")
        self.leases.close_lease("l1", task="t1", status="canceled", operation_key="c")
        with self.assertRaises(ValueError):
            self.lease(op="lease-l1-bis")
        with self.assertRaises(LeaseExpiredError):
            self.leases.validate_lease("l1", incarnation=1)


class EvidenceTests(Fixture):
    def intake(self, did: str, subject: str = "s", op: str | None = None, data: bytes = b"x") -> int:
        ev = EvidenceLedger(self.journal, self.proj)
        return ev.intake(task="t1", diagnostic_id=did, subject=subject, criterion="c1", kind="contradiction",
                         payload_digest=self.seal(data), signer="v", operation_key=op or f"in-{did}-{subject}")

    def test_diagnostic_id_cannot_be_reused_to_move_or_reopen_a_confirmed_contradiction(self) -> None:
        ev = EvidenceLedger(self.journal, self.proj)
        self.intake("d1", "subj-a")
        ev.triage(task="t1", diagnostic_id="d1", disposition="CONTRADICTION_CONFIRMED", reason="repro", operation_key="tr1")
        with self.assertRaises(ValueError):
            self.intake("d1", "subj-b", op="other-key")  # would otherwise unblock subj-a
        self.assertTrue(ev.frontier("t1", "subj-a").blocks_subject)
        self.assertEqual(self.intake("d1", "subj-a", op="dup-key"), 1)  # same content: no new revision
        self.assertEqual(ev.frontier("t1", "subj-a").evidence_revision, 1)
        with self.assertRaises(ValueError):  # a confirmed contradiction cannot be quietly closed
            ev.triage(task="t1", diagnostic_id="d1", disposition="IRRELEVANT_CLOSED", reason="oops", operation_key="tr2")
        self.assertEqual(ev.frontier("t1", "subj-a").confirmed_contradictions, ("d1",))
        # The same triage replayed (lost response) is idempotent.
        ev.triage(task="t1", diagnostic_id="d1", disposition="CONTRADICTION_CONFIRMED", reason="repro", operation_key="tr1")

    def test_raw_journal_duplicates_are_ignored_by_projection(self) -> None:
        ev = EvidenceLedger(self.journal, self.proj)
        self.intake("d1")
        ev.triage(task="t1", diagnostic_id="d1", disposition="CONTRADICTION_CONFIRMED", reason="r", operation_key="tr1")
        digest = self.seal(b"y")
        self.journal.append("EVIDENCE_INTAKE", "t1", "raw-dup", {"diagnostic_id": "d1", "subject": "elsewhere", "criterion": "c",
                            "kind": "contradiction", "payload_digest": digest, "signer": "v"}, payload_digests=(digest,))
        self.journal.append("EVIDENCE_TRIAGED", "t1", "raw-retriage", {"diagnostic_id": "d1", "disposition": "IRRELEVANT_CLOSED",
                            "reason": "x"})
        self.proj.replay()
        self.assertTrue(ev.frontier("t1", "s").blocks_subject)
        self.assertEqual(ev.frontier("t1", "s").evidence_revision, 1)


class MailboxTests(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.lease()
        self.ev = EvidenceLedger(self.journal, self.proj)
        self.inv = StorageInventory(self.journal, self.blobs)
        self.mb = JournaledMailbox(self.journal, self.proj, self.leases, self.ev, inventory=self.inv)
        self.manifest = self.seal(b'{"m":1}')
        self.acl = ScopedObjectStore(self.blobs, self.proj)  # a real live ACL, not an allow-all callback
        self.acl.register_object(b'{"m":1}', classification="internal", required_views={"packet:view"})
        self.acl.set_principal_access("alice", classification="internal", views={"packet:view"})

    def publish(self, op="pub", **kw):
        args = dict(
            task="t1", packet_id="p1", recipient="alice", manifest_blob=self.manifest, subject="s",
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1,
            expected_plan_version=1, expected_evidence_revision=0, epoch_id="e1", incarnation=1,
            lease_id="l1", target_status="MATCHED_AT_OBSERVATION", access_until_s=5000, operation_key=op,
        )
        args.update(kw)
        return publish_covered(self.mb, **args)

    def reader(self, **kw):
        return FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.t[0],
                                   acl_check=self.acl.acl_check_for([self.manifest]), inventory=self.inv, **kw)

    def withdrawals(self):
        return [e for e in self.journal.read_entries() if e.event_type == "MAILBOX_WITHDRAWN"]

    def test_post_publish_revoke_creates_exactly_one_withdrawal_and_blocks_reads(self) -> None:
        self.assertEqual(self.publish().status, "PUBLISHED")
        seq1, done1 = self.mb.revoke_authority(scope_type="release", target_id="rel-1", reason="bad", operation_key="rv")
        seq2, done2 = self.mb.revoke_authority(scope_type="release", target_id="rel-1", reason="bad", operation_key="rv")
        self.assertEqual((seq1, done1, done2), (seq2, ("p1",), ()))
        self.assertEqual(self.mb.reconcile_withdrawals(), ())
        self.assertEqual(len(self.withdrawals()), 1)
        with self.assertRaises(PacketReadDeniedError):
            self.reader().read_packet(task="t1", recipient="alice")
        self.assertEqual(self.publish(op="pub-2").status, "PUBLISHED")  # same packet replay stays history

    def test_publish_vs_revoke_race_is_serialised_either_way(self) -> None:
        for run in ("a", "b"):
            with self.subTest(run=run):
                task, epoch, lease_id, rel = f"tp{run}", f"ep{run}", f"lp{run}", f"rel-{run}"
                self.admit(task, epoch, rel)
                self.lease(lease_id, task, epoch, op=f"lease-{lease_id}")
                gate = threading.Barrier(2)
                out: dict[str, object] = {}

                def do_publish():
                    gate.wait()
                    out["pub"] = self.publish(op=f"pub-{task}", task=task, packet_id=f"pk-{task}", epoch_id=epoch,
                                              lease_id=lease_id)

                def do_revoke():
                    gate.wait()
                    out["rev"] = self.mb.revoke_authority(scope_type="release", target_id=rel, reason="r", operation_key=f"rv-{task}")

                ts = [threading.Thread(target=f) for f in (do_publish, do_revoke)]
                for th in ts:
                    th.start()
                for th in ts:
                    th.join()
                self.proj.replay()
                packets = self.proj.conn.execute("SELECT withdrawn FROM auth_mailbox_packets WHERE task=?", (task,)).fetchall()
                if out["pub"].status == "PUBLISHED":  # ordered before the revoke: must end withdrawn, exactly once
                    self.assertEqual(packets, [(1,)])
                else:  # ordered after the revoke: refused, nothing published or left to withdraw
                    self.assertEqual(packets, [])
                self.assertEqual(len([w for w in self.withdrawals() if w.entity == task]), len(packets))

    def test_missing_payload_freezes_dependents_and_restore_unfreezes(self) -> None:
        digest = self.seal(b"counterexample")
        self.ev.intake(task="t1", diagnostic_id="d", subject="s", criterion="c1", kind="irrelevant",
                       payload_digest=digest, signer="v", operation_key="in-d")
        self.ev.triage(task="t1", diagnostic_id="d", disposition="IRRELEVANT_CLOSED", reason="r", operation_key="tr-d")
        self.assertEqual(self.publish(expected_evidence_revision=1).status, "PUBLISHED")
        (self.blobs.blobs / digest).unlink()
        self.assertEqual(self.publish(op="pub-x", expected_evidence_revision=1).status, "HOLD_FROZEN")
        with self.assertRaises(PacketReadDeniedError) as cm:
            self.reader().read_packet(task="t1", recipient="alice")
        self.assertEqual(cm.exception.code, "FROZEN")
        led = ReservationLedger(self.journal, self.proj, pool_limits={"s": 1}, inventory=self.inv)
        with self.assertRaises(AuthorityFrozenError):
            led.prepare(effect_key="e", task="t1", epoch_id="e1", incarnation=1, budget_pool="s", amount=1,
                        destination="d", payload={})
        self.seal(b"counterexample")  # valid restore of the same bytes
        self.reader().read_packet(task="t1", recipient="alice")

    def test_keyed_read_retry_replays_the_same_grant(self) -> None:
        self.publish()
        r1 = self.reader().read_packet(task="t1", recipient="alice", operation_key="read-1")
        r2 = self.reader().read_packet(task="t1", recipient="alice", operation_key="read-1")
        self.assertEqual((r1.dispatch_id, r1.dispatched_seq), (r2.dispatch_id, r2.dispatched_seq))
        self.assertEqual(len([e for e in self.journal.read_entries() if e.event_type == "READ_DISPATCHED"]), 1)


class ReservationTests(Fixture):
    def test_last_slot_race_across_instances_and_restore_keeps_spent_slot(self) -> None:
        j2 = self.new_journal()  # separate sequencer object over the same files
        p2 = AuthorityProjection(self.root / "p2.sqlite", j2)
        ledgers = [ReservationLedger(self.journal, self.proj, pool_limits={"s": 1}),
                   ReservationLedger(j2, p2, pool_limits={"s": 1})]
        gate = threading.Barrier(2)
        results: list[str] = []

        def go(idx):
            gate.wait()
            try:
                ledgers[idx].prepare(effect_key=f"eff-{idx}", task="t1", epoch_id="e1", incarnation=1, budget_pool="s",
                                     amount=1, destination="d", payload={"i": idx})
                results.append("ok")
            except CapacityExceededError:
                results.append("denied")

        ts = [threading.Thread(target=go, args=(i,)) for i in range(2)]
        for th in ts:
            th.start()
        for th in ts:
            th.join()
        self.assertEqual(sorted(results), ["denied", "ok"])
        # Restore an empty projection: the journal alone still shows the spent slot.
        p2.close()
        (self.root / "p3.sqlite").unlink(missing_ok=True)
        p3 = AuthorityProjection(self.root / "p3.sqlite", self.new_journal())
        led = ReservationLedger(self.new_journal(), p3, pool_limits={"s": 1})
        self.assertEqual(led.remaining_capacity("s"), 0)
        p3.close()


class TrustTests(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.cust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)

    def _receipt(self, priv, rid, body=None):
        body = body or {"task": "t1", "outcome": "PASS"}
        return WitnessedReceipt(rid, "v1", body, ed25519_sign(priv, b"forgeproof.receipt.v1\x00" + canonical_json(body)))

    def test_second_revocation_cannot_widen_the_compromise_window(self) -> None:
        priv, pub = ed25519_generate_keypair()
        self.cust.enroll_key(custodian_id="c", key_id="v1", role="verifier", public_key=pub, operation_key="en")
        wit = self.cust.witness_receipt(self._receipt(priv, "r1"), operation_key="w1")
        self.cust.revoke_key(custodian_id="c", key_id="v1", compromised_at_seq=wit.witnessed_seq + 1,
                             reason="leak", operation_key="rv1")
        # Attacker with custodian API access tries to push the window far out to legitimise backdated records.
        self.cust.revoke_key(custodian_id="c", key_id="v1", compromised_at_seq=10_000, reason="again", operation_key="rv2")
        key = self.cust.get_key("v1")
        self.assertEqual(key.compromised_at_seq, wit.witnessed_seq + 1)
        self.cust.verify_receipt(wit)  # genuinely witnessed pre-compromise receipt still validates
        late = self._receipt(priv, "r-late", {"task": "t1", "outcome": "FAIL"})
        late_entry = self.journal.append("RECEIPT_WITNESSED", "r-late", "late-w", {
            "receipt_id": "r-late", "signer_key_id": "v1",
            "body_digest": __import__("hashlib").sha256(canonical_json(late.body)).hexdigest(),
            "signature_hex": late.signature.hex()})
        with self.assertRaises(TrustCustodyError):  # witnessed after revocation
            self.cust.verify_receipt(WitnessedReceipt("r-late", "v1", late.body, late.signature, witnessed_seq=late_entry.sequence))

    def test_revoked_key_cannot_be_reenrolled_or_unrevoked_by_raw_replay(self) -> None:
        priv, pub = ed25519_generate_keypair()
        self.cust.enroll_key(custodian_id="c", key_id="v1", role="verifier", public_key=pub, operation_key="en")
        self.cust.revoke_key(custodian_id="c", key_id="v1", compromised_at_seq=0, reason="x", operation_key="rv")
        self.journal.append("TRUST_KEY_ENROLLED", "v1", "raw-reenroll",
                            {"custodian_id": "c", "key_id": "v1", "role": "owner", "public_key_hex": pub.hex()})
        self.proj.replay()
        key = self.cust.get_key("v1")
        self.assertEqual(key.role, "verifier")
        self.assertIsNotNone(key.revoked_seq)

    def test_authenticated_custodian_enrollment_rejects_self_approval_and_forged_scope(self) -> None:
        c_priv, c_pub = ed25519_generate_keypair()
        _, v_pub = ed25519_generate_keypair()
        a_priv, a_pub = ed25519_generate_keypair()
        strict = dict(require_authenticated_custodian=True)
        self.cust.enroll_key(custodian_id="root", key_id="root", role="custodian", public_key=c_pub,
                             operation_key="boot", bootstrap_root_custodian=True, **strict)
        with self.assertRaises(TrustCustodyError):  # second bootstrap
            self.cust.enroll_key(custodian_id="x", key_id="x", role="custodian", public_key=a_pub,
                                 operation_key="boot2", bootstrap_root_custodian=True, **strict)
        with self.assertRaises(TrustCustodyError):  # unsigned
            self.cust.enroll_key(custodian_id="root", key_id="v1", role="verifier", public_key=v_pub, operation_key="e1", **strict)
        sig_for_verifier = sign_enrollment_request(c_priv, custodian_id="root", key_id="v1", role="verifier", public_key=v_pub)
        with self.assertRaises(TrustCustodyError):  # signature scoped to role=verifier cannot enroll a builder
            self.cust.enroll_key(custodian_id="root", key_id="v1", role="builder", public_key=v_pub, operation_key="e2",
                                 custodian_signature=sig_for_verifier, **strict)
        with self.assertRaises(TrustCustodyError):  # unenrolled custodian signing its own authority
            self.cust.enroll_key(custodian_id="rogue", key_id="v1", role="verifier", public_key=v_pub, operation_key="e3",
                                 custodian_signature=sign_enrollment_request(a_priv, custodian_id="rogue", key_id="v1",
                                                                             role="verifier", public_key=v_pub), **strict)
        ok = self.cust.enroll_key(custodian_id="root", key_id="v1", role="verifier", public_key=v_pub, operation_key="e4",
                                  custodian_signature=sig_for_verifier, **strict)
        self.assertEqual(ok.role, "verifier")


class RecoveryDrillTests(unittest.TestCase):
    def test_drill_records_single_withdrawal_frozen_protected_ops_and_positions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_recovery_drill(Path(tmp) / "drill")
        self.assertTrue(res.at_f05_single_withdrawal)
        self.assertTrue(res.at_f14_frozen_domain_blocks_protected_ops)
        positions = dict(res.store_positions)
        self.assertEqual(positions["journal_head_before_loss"], positions["witness_sequence"])
        self.assertEqual(positions["clock_s"], 1000)


if __name__ == "__main__":
    unittest.main()
