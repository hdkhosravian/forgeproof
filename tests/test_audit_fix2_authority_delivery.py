"""Second-pass audit regressions: witnessed issuance, authority-derived coverage, PREPARE deadlines, journaled
pool limits, signed intake, authenticated revocation, read-time trust/frontier re-checks and AT-F11."""
from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

import base64

import test_fixture_receipts as fixtures
from authority_support import SUPPORT_VERIFIER_ID, publish_covered, witnessed_receipt
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger, intake_signing_bytes
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.authority.trust import (
    TrustCustodian,
    TrustCustodyError,
    WitnessedReceipt,
    sign_enrollment_request,
    sign_revocation_request,
)
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.acl import ScopedObjectStore
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.authority.crypto import ed25519_public_key_from_private
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.build.binding import sign_fixture_build
from forgeproof.build.fixture import BASE, observe_fixture_environment
from forgeproof.build.supervised import start_fixture_build
from forgeproof.delivery.eligibility import publish_fixture_packet
from forgeproof.delivery.reads import read_fixture_packet
from forgeproof.delivery.verify_packet import verify_fixture_bundle
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.triage import assess_fixture_eligibility, ingest_fixture_diagnostic


class AuthorityBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.t = [1000.0]
        self.clock = SuspendAwareClock(lambda: self.t[0], lambda: self.t[0], lambda: self.t[0], clock_uncertainty_s=1.0)
        self.journal = AuthorityJournal(
            self.root / "j" / "a.log", self.root / "w" / "hw.json", self.blobs, domain_id="d", clock=lambda: self.t[0]
        )
        self.proj = AuthorityProjection(self.root / "p.sqlite", self.journal)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.leases = LeaseManager(self.journal, self.proj, self.clock)
        self.trust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)
        self.ev = EvidenceLedger(self.journal, self.proj)
        self.mb = JournaledMailbox(self.journal, self.proj, self.leases, self.ev)
        self.manifest = self.blobs.seal(self.blobs.stage(b'{"m":1}'))

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def admit(self, task="t1", epoch="e1", release="rel-1", criteria=("c1",), deadline=2000, lease=True):
        self.journal.append(
            "CONTRACT_ADMITTED", task, f"admit:{task}",
            {"repository": "r", "principal": "alice", "release": release, "epoch_id": epoch,
             "deadline": deadline, "scope": ["a"], "criteria": list(criteria)}, incarnation=1)
        self.proj.replay()
        if lease:
            self.leases.issue_lease(lease_id=f"l-{task}", task=task, epoch_id=epoch, workload="w", incarnation=1,
                                    generation=1, request_deadline_s=1900, lease_deadline_s=1900,
                                    operation_key=f"lease-{task}")

    def pub_args(self, task="t1", subject="s", op="pub", **kw):
        args = dict(
            task=task, packet_id=f"p-{task}-{subject}", recipient="alice", manifest_blob=self.manifest, subject=subject,
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1, expected_plan_version=1,
            expected_evidence_revision=self.ev.frontier(task, subject).evidence_revision, epoch_id=f"e{task[1:]}",
            incarnation=1, lease_id=f"l-{task}", target_status="MATCHED_AT_OBSERVATION", access_until_s=5000,
            operation_key=f"{op}-{task}-{subject}",
        )
        args.update(kw)
        return args

    def seal(self, data: bytes) -> str:
        return self.blobs.seal(self.blobs.stage(data))

    def intake(self, task, did, subject, kind="contradiction", ev=None):
        return (ev or self.ev).intake(task=task, diagnostic_id=did, subject=subject, criterion="c1", kind=kind,
                                      payload_digest=self.seal(did.encode()), signer="v", operation_key=f"in-{task}-{did}")


class WitnessedCoverageTests(AuthorityBase):
    """Gaps 1 and 2: coverage is derived from independently witnessed receipts, never asserted."""

    def setUp(self) -> None:
        super().setUp()
        self.admit(criteria=("c1", "c2"))
        self.priv, pub = ed25519_generate_keypair()
        self.mb.trust = self.trust
        self.trust.enroll_key(custodian_id="c", key_id="v1", role="verifier", public_key=pub, operation_key="en-v1")

    def receipt(self, criterion, rid, *, subject="s", task="t1"):
        body = {"task": task, "subject": subject, "criterion": criterion, "outcome": "PASS"}
        return WitnessedReceipt(rid, "v1", body, ed25519_sign(self.priv, b"forgeproof.receipt.v1\x00" + canonical_json(body)))

    def test_unwitnessed_receipt_from_currently_valid_key_is_refused_until_witnessed(self) -> None:
        raw = (self.receipt("c1", "r1"), self.receipt("c2", "r2"))
        out = self.mb.publish(**self.pub_args(), receipts=raw)
        self.assertEqual(out.status, "HOLD_COVERAGE")
        self.assertIn("witnessed", out.reason)
        # A witness sequence pointing at some unrelated journal entry proves nothing.
        forged = tuple(replace(r, witnessed_seq=1) for r in raw)
        self.assertEqual(self.mb.publish(**self.pub_args(op="forged"), receipts=forged).status, "HOLD_COVERAGE")
        witnessed = tuple(self.trust.witness_receipt(r, operation_key=f"w-{r.receipt_id}") for r in raw)
        self.assertEqual(self.mb.publish(**self.pub_args(op="ok"), receipts=witnessed).status, "PUBLISHED")

    def test_receipt_must_bind_the_task_and_signer_must_be_currently_unrevoked(self) -> None:
        no_task = WitnessedReceipt("rn", "v1", {"subject": "s", "criterion": "c1", "outcome": "PASS"},
                                   ed25519_sign(self.priv, b"forgeproof.receipt.v1\x00" + canonical_json(
                                       {"subject": "s", "criterion": "c1", "outcome": "PASS"})))
        self.assertEqual(self.mb.publish(**self.pub_args(), receipts=(no_task,)).status, "HOLD_COVERAGE")
        good = tuple(self.trust.witness_receipt(self.receipt(c, f"r-{c}"), operation_key=f"w-{c}") for c in ("c1", "c2"))
        self.trust.revoke_key(custodian_id="c", key_id="v1", compromised_at_seq=10_000, reason="leak", operation_key="rv")
        out = self.mb.publish(**self.pub_args(op="revoked"), receipts=good)
        self.assertEqual(out.status, "HOLD_COVERAGE")
        self.assertIn("revoked", out.reason)

    def test_caller_asserted_coverage_is_ignored_and_criteria_cannot_be_narrowed(self) -> None:
        bare = JournaledMailbox(self.journal, self.proj, self.leases, self.ev)  # no trust custodian at all
        out = bare.publish(**self.pub_args(), verdict_covered=True)
        self.assertEqual((out.status, "custodian" in out.reason), ("HOLD_COVERAGE", True))
        only_c1 = (self.trust.witness_receipt(self.receipt("c1", "r1"), operation_key="w1"),)
        out = self.mb.publish(**self.pub_args(op="narrow"), receipts=only_c1, required_criteria=["c1"], verdict_covered=True)
        self.assertEqual(out.status, "HOLD_COVERAGE")
        self.assertIn("c2", out.reason)


class ReservationTests(AuthorityBase):
    """Gaps 3 and 5."""

    def setUp(self) -> None:
        super().setUp()
        self.admit(lease=True)

    def prep(self, led, key="eff", **kw):
        return led.prepare(effect_key=key, task="t1", epoch_id="e1", incarnation=1, budget_pool="s", amount=1,
                           destination="d", payload={"k": key}, **kw)

    def test_prepare_refuses_at_epoch_request_and_lease_expiry(self) -> None:
        led = ReservationLedger(self.journal, self.proj, pool_limits={"s": 9})
        self.t[0] = 1999.0
        self.prep(led, "before-epoch-deadline")
        self.t[0] = 2000.0  # epoch deadline reached: the lease-less ledger still enforces it
        with self.assertRaises(LeaseExpiredError):
            self.prep(led, "after-epoch-deadline")
        self.t[0] = 1000.0
        with self.assertRaises(LeaseExpiredError):
            self.prep(led, "request-expired", request_deadline_s=999)
        self.prep(led, "request-live", request_deadline_s=1500)

        strict = ReservationLedger(self.journal, self.proj, pool_limits={"s": 9}, leases=self.leases)
        with self.assertRaises(ValueError):  # a lease-bound ledger demands the lease at the boundary
            self.prep(strict, "no-lease")
        self.prep(strict, "leased", lease_id="l-t1")
        self.t[0] = 1899.0  # lease deadline 1900 minus 1s uncertainty
        with self.assertRaises(LeaseExpiredError):
            self.prep(strict, "lease-expired", lease_id="l-t1")

    def test_pool_limits_are_journaled_and_cannot_be_loosened_by_restart(self) -> None:
        first = ReservationLedger(self.journal, self.proj, pool_limits={"s": 1})
        self.prep(first, "spent")
        self.assertEqual(first.remaining_capacity("s"), 0)
        loosened = ReservationLedger(self.journal, self.proj, pool_limits={"s": 5})
        with self.assertRaises(ValueError):
            self.prep(loosened, "extra")
        with self.assertRaises(ValueError):
            loosened.remaining_capacity("s")
        # A restart that passes no limits, or restores an empty projection, still sees the journaled limit.
        for led in (ReservationLedger(self.journal, self.proj),):
            self.assertEqual(led.remaining_capacity("s"), 0)
            with self.assertRaises(CapacityExceededError):
                self.prep(led, "another")
        self.proj.close()
        self.proj = AuthorityProjection(self.root / "restored.sqlite", self.journal)
        self.assertEqual(ReservationLedger(self.journal, self.proj).remaining_capacity("s"), 0)


class EvidenceFrontierTests(AuthorityBase):
    """Gaps 4, 6 and the AT-F11 authority-level races."""

    def test_pending_new_requirement_blocks_publish_until_approved(self) -> None:
        self.admit()
        self.intake("t1", "req", "s", kind="new_requirement")
        self.ev.triage(task="t1", diagnostic_id="req", disposition="NEW_REQUIREMENT_PENDING", reason="needs owner",
                       operation_key="tr-req")
        frontier = self.ev.frontier("t1", "other-subject")  # task-wide, not subject-scoped
        self.assertEqual(frontier.pending_requirements, ("req",))
        self.assertTrue(frontier.blocks_subject)
        out = publish_covered(self.mb, **self.pub_args())
        self.assertEqual((out.status, "requirement" in out.reason), ("HOLD_EVIDENCE_FRONTIER", True))
        self.ev.triage(task="t1", diagnostic_id="req", disposition="NEW_REQUIREMENT_APPROVED", reason="approved",
                       operation_key="tr-req2", amended_plan={"plan_version": 2, "criteria": ["c1"]})
        self.assertEqual(self.ev.frontier("t1", "s").pending_requirements, ())
        out = publish_covered(self.mb, **self.pub_args(op="after", expected_plan_version=2))
        self.assertEqual(out.status, "PUBLISHED")

    def test_intake_requires_a_currently_valid_signed_verifier(self) -> None:
        self.admit()
        priv, pub = ed25519_generate_keypair()
        self.trust.enroll_key(custodian_id="c", key_id="v1", role="verifier", public_key=pub, operation_key="en")
        ev = EvidenceLedger(self.journal, self.proj, trust=self.trust)
        digest = self.seal(b"counterexample")
        base = dict(task="t1", diagnostic_id="d1", subject="s", criterion="c1", kind="contradiction",
                    payload_digest=digest, signer="v1")
        sig = ed25519_sign(priv, intake_signing_bytes(**base))
        with self.assertRaises(TrustCustodyError):  # unsigned
            ev.intake(**base, operation_key="i0")
        with self.assertRaises(TrustCustodyError):  # signature over different content
            ev.intake(**base, operation_key="i1", signature=ed25519_sign(priv, intake_signing_bytes(**{**base, "subject": "x"})))
        with self.assertRaises(TrustCustodyError):  # unenrolled signer
            ev.intake(**{**base, "signer": "ghost"}, operation_key="i2", signature=sig)
        _, other_pub = ed25519_generate_keypair()
        self.trust.enroll_key(custodian_id="c", key_id="own", role="owner", public_key=other_pub, operation_key="en-o")
        with self.assertRaises(TrustCustodyError):  # wrong role
            ev.intake(**{**base, "signer": "own"}, operation_key="i3", signature=sig)
        self.assertEqual(ev.frontier("t1", "s").evidence_revision, 0)
        self.assertEqual(ev.intake(**base, operation_key="i4", signature=sig), 1)
        self.assertEqual(ev.intake(**base, operation_key="i5", signature=sig), 1)  # replay is idempotent
        self.trust.revoke_key(custodian_id="c", key_id="v1", compromised_at_seq=10_000, reason="leak", operation_key="rv")
        with self.assertRaises(TrustCustodyError):
            ev.intake(**{**base, "diagnostic_id": "d2"}, operation_key="i6",
                      signature=ed25519_sign(priv, intake_signing_bytes(**{**base, "diagnostic_id": "d2"})))

    def test_at_f11_spurious_closed_contradiction_held_and_repaired_subject_rechecked(self) -> None:
        self.admit(criteria=("c1",))
        self.intake("t1", "spur", "green", kind="irrelevant")
        self.ev.triage(task="t1", diagnostic_id="spur", disposition="IRRELEVANT_CLOSED", reason="not about c1",
                       operation_key="tr-spur")
        self.assertFalse(self.ev.frontier("t1", "green").blocks_subject)  # spurious diagnostic closed with reasons
        # Race, side one: a publish compared against the frontier before the intake is stale.
        self.assertEqual(publish_covered(self.mb, **self.pub_args(subject="green", expected_evidence_revision=0)).status,
                         "HOLD_EVIDENCE_DRIFT")
        # The reproducible violation of the same criterion against the previously green artifact.
        self.intake("t1", "real", "green")
        rev = self.ev.frontier("t1", "green").evidence_revision
        out = publish_covered(self.mb, **self.pub_args(subject="green", op="untriaged", expected_evidence_revision=rev))
        self.assertEqual(out.status, "HOLD_EVIDENCE_FRONTIER")
        self.ev.triage(task="t1", diagnostic_id="real", disposition="CONTRADICTION_CONFIRMED", reason="repro",
                       operation_key="tr-real")
        out = publish_covered(self.mb, **self.pub_args(subject="green", op="confirmed", expected_evidence_revision=rev))
        self.assertEqual(out.status, "HOLD_CONTRADICTION")
        # Recheck of the repaired subject (new identity): the old subject's hold does not transfer, but its own
        # receipts, frontier and revision are checked afresh.
        self.assertEqual(self.ev.frontier("t1", "repaired").confirmed_contradictions, ())
        stale_receipt_for_green = publish_covered(
            self.mb, **self.pub_args(subject="repaired", op="rep0", expected_evidence_revision=rev),
            receipts=(witnessed_receipt(self.mb.trust, task="t1", subject="green", criterion="c1"),))
        self.assertEqual(stale_receipt_for_green.status, "HOLD_COVERAGE")  # green's PASS cannot cover the repaired subject
        out = publish_covered(self.mb, **self.pub_args(subject="repaired", op="rep1", expected_evidence_revision=rev))
        self.assertEqual(out.status, "PUBLISHED")

    def test_at_f11_publish_before_frontier_stays_history_but_reads_stop_after_it(self) -> None:
        self.admit()
        out = publish_covered(self.mb, **self.pub_args())
        self.assertEqual(out.status, "PUBLISHED")  # race, side two: ordered before the contradiction
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.t[0],
                                     acl_check=lambda r, t: True)
        reader.read_packet(task="t1", recipient="alice")
        self.intake("t1", "late", "s")
        with self.assertRaises(PacketReadDeniedError) as pending:
            reader.read_packet(task="t1", recipient="alice")
        self.assertEqual(pending.exception.code, "EVIDENCE_HOLD")
        self.ev.triage(task="t1", diagnostic_id="late", disposition="IRRELEVANT_CLOSED", reason="spurious",
                       operation_key="tr-late")
        reader.read_packet(task="t1", recipient="alice")  # closed diagnostics hold nothing
        self.intake("t1", "real", "s")
        self.ev.triage(task="t1", diagnostic_id="real", disposition="CONTRADICTION_CONFIRMED", reason="repro",
                       operation_key="tr-real")
        with self.assertRaises(PacketReadDeniedError) as confirmed:
            reader.read_packet(task="t1", recipient="alice")
        self.assertEqual(confirmed.exception.code, "EVIDENCE_HOLD")


class TrustCustodyTests(AuthorityBase):
    """Gap 7: revocation and enrollment can require an authenticated custodian."""

    def test_authenticated_revocation_requires_a_signed_active_custodian(self) -> None:
        cust_priv, cust_pub = ed25519_generate_keypair()
        _, v_pub = ed25519_generate_keypair()
        rogue_priv, _ = ed25519_generate_keypair()
        strict = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=True)
        strict.enroll_key(custodian_id="root", key_id="root", role="custodian", public_key=cust_pub,
                          operation_key="boot", bootstrap_root_custodian=True)
        with self.assertRaises(TrustCustodyError):  # instance default demands a signature to enroll
            strict.enroll_key(custodian_id="root", key_id="v1", role="verifier", public_key=v_pub, operation_key="e0")
        strict.enroll_key(custodian_id="root", key_id="v1", role="verifier", public_key=v_pub, operation_key="e1",
                          custodian_signature=sign_enrollment_request(cust_priv, custodian_id="root", key_id="v1",
                                                                      role="verifier", public_key=v_pub))
        kw = dict(custodian_id="root", key_id="v1", compromised_at_seq=5, reason="leak")
        with self.assertRaises(TrustCustodyError):  # unauthenticated revoke
            strict.revoke_key(**kw, operation_key="r0")
        with self.assertRaises(TrustCustodyError):  # signature scoped to a different window
            strict.revoke_key(**kw, operation_key="r1",
                              custodian_signature=sign_revocation_request(cust_priv, **{**kw, "compromised_at_seq": 9999}))
        with self.assertRaises(TrustCustodyError):  # unenrolled custodian signing its own authority
            strict.revoke_key(**{**kw, "custodian_id": "rogue"}, operation_key="r2",
                              custodian_signature=sign_revocation_request(rogue_priv, **{**kw, "custodian_id": "rogue"}))
        self.assertIsNone(strict.get_key("v1").revoked_seq)
        strict.revoke_key(**kw, operation_key="r3", custodian_signature=sign_revocation_request(cust_priv, **kw))
        self.assertIsNotNone(strict.get_key("v1").revoked_seq)


class ReadTimeTrustAndAclTests(AuthorityBase):
    """Gaps 8 and 9."""

    def test_read_stops_when_a_signer_of_the_published_packet_is_revoked(self) -> None:
        self.admit()
        self.assertEqual(publish_covered(self.mb, **self.pub_args()).status, "PUBLISHED")
        self.assertEqual(self.proj.packet_signers("t1"), (SUPPORT_VERIFIER_ID,))
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.t[0],
                                     acl_check=lambda r, t: True)
        reader.read_packet(task="t1", recipient="alice")
        self.mb.trust.revoke_key(custodian_id="c", key_id=SUPPORT_VERIFIER_ID, compromised_at_seq=10_000,
                                 reason="leak", operation_key="rv")
        with self.assertRaises(PacketReadDeniedError) as ctx:
            reader.read_packet(task="t1", recipient="alice")
        self.assertEqual(ctx.exception.code, "REVOKED")

    def test_acl_check_is_mandatory_and_a_live_scoped_acl_revokes_reads(self) -> None:
        for bad in (None, True, "allow"):
            with self.subTest(acl_check=bad), self.assertRaises(ValueError):
                FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: 0.0, acl_check=bad)
        with self.assertRaises(TypeError):
            FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: 0.0)
        self.admit()
        acl = ScopedObjectStore(self.blobs, self.proj)
        digest = acl.register_object(b'{"m":1}', classification="internal", required_views={"packet:view"})
        acl.set_principal_access("alice", classification="internal", views={"packet:view"})
        self.assertEqual(digest, self.manifest)
        publish_covered(self.mb, **self.pub_args())
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.t[0],
                                     acl_check=acl.acl_check_for([digest]))
        reader.read_packet(task="t1", recipient="alice")
        acl.revoke_view("alice", "packet:view")
        with self.assertRaises(PacketReadDeniedError) as ctx:
            reader.read_packet(task="t1", recipient="alice")
        self.assertEqual(ctx.exception.code, "ACL_DENIED")

    def test_recovery_drill_uses_real_acl_trust_and_signed_intake(self) -> None:
        from forgeproof.ops.recovery import run_recovery_drill

        res = run_recovery_drill(self.root / "drill")
        self.assertTrue(res.at_f05_post_revoke_read_blocked and res.at_f14_contradiction_hold_survived)
        self.assertTrue(res.at_f02_spent_reservation_preserved)


class FixtureFrontierTests(unittest.TestCase):
    """AT-F11 and gaps 4/8 at the fixture entry points (ingest, publish, read, verify)."""

    @classmethod
    def setUpClass(cls):
        fixtures.FixtureReceiptLedgerTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.FixtureReceiptLedgerTest.tearDownClass()

    def setUp(self):
        self.fx = fixtures.FixtureReceiptLedgerTest('runTest')
        self.fx.setUp()
        self.issued = self.fx.issue()
        self.fx.accept(self.issued.receipt, self.issued.obligation)
        seed = bytes([4]) * 32
        self.builder_trust = {'builder': ed25519_public_key_from_private(seed)}
        environment = observe_fixture_environment()
        session = start_fixture_build(self.fx.build.repo, BASE, self.fx.task_fixture.proposal,
            allowed_paths={'next_integer.py'}, expected_environment=environment, output_parent=self.fx.build.root)
        try:
            self.assertEqual(session.wait(), 0)
            self.build_record = sign_fixture_build(session, self.fx.build.store,
                repository=self.fx.build.repo, commit=BASE, patch=self.fx.task_fixture.proposal,
                allowed_paths={'next_integer.py'}, expected_environment=environment, signer='builder',
                sign=lambda data: ed25519_sign(seed, data), trusted_builders=self.builder_trust,
                excluded_keys=tuple(self.fx.service.keys.values()) + tuple(self.fx.trust.values()))
        finally:
            session.close()
        self.plan = self.fx.task_fixture.sign('owner', 'verification_plan', self.fx.plan)

    def tearDown(self):
        self.fx.tearDown()

    def diagnostic(self, did, kind='contradiction', criterion=None, evidence=b'counterexample'):
        obligation = self.issued.obligation
        body = {'id': did, 'task': obligation.task, 'subject': obligation.subject_digest,
                'criterion': criterion or obligation.criterion, 'kind': kind,
                'definition': obligation.definition_digest, 'evidence': self.fx.build.store.seal(self.fx.build.store.stage(evidence))}
        doc = SignedDocument(body, 'verifier', self.fx.private.sign(signing_bytes('diagnostic', body)))
        return ingest_fixture_diagnostic(self.fx.service, 'alice', doc, obligation, store=self.fx.build.store,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded)

    def publish(self, intent='publish'):
        return publish_fixture_packet(self.fx.service, 'alice', self.fx.task, intent,
            recipients={'alice': 'reviewer'}, access_until=5000,
            base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(),
            build_record=self.build_record, trusted_builders=self.builder_trust, excluded_builder_keys=(),
            signed_plan=self.plan, observation=self.fx.build.observation, store=self.fx.build.store,
            drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked,
            excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)

    def read(self, **kw):
        return read_fixture_packet(self.fx.db, self.fx.build.store, self.fx.task, 'reviewer',
                                   authorize=lambda recipient, task: True, clock=lambda: 1235, **kw)

    def test_spurious_closed_then_reproducible_contradiction_holds_publication(self):
        self.assertEqual(self.diagnostic('spurious', kind='irrelevant')['disposition'], 'IRRELEVANT_CLOSED')
        self.assertEqual(self.diagnostic('dup', kind='irrelevant')['disposition'], 'DUPLICATE_CLOSED')
        self.assertEqual(self.diagnostic('real')['disposition'], 'CONTRADICTION_PENDING')
        self.assertEqual(self.publish(), {'status': 'HOLD_CONTRADICTION'})
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 0)

    def test_pending_new_requirement_holds_publication_and_eligibility(self):
        self.assertEqual(self.diagnostic('req', kind='new_requirement', criterion='extra')['disposition'],
                         'NEW_REQUIREMENT_PENDING')
        self.assertEqual(assess_fixture_eligibility(self.fx.service, 'alice', self.issued.obligation,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded),
            'HOLD_EVIDENCE_FRONTIER')
        self.assertEqual(self.publish(), {'status': 'HOLD_EVIDENCE_FRONTIER'})
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 0)

    def test_publish_before_the_frontier_is_history_but_later_evidence_and_trust_stop_new_reads(self):
        self.assertEqual(self.diagnostic('spurious', kind='irrelevant')['disposition'], 'IRRELEVANT_CLOSED')
        self.assertEqual(self.publish(), {'status': 'PUBLISHED_FIXTURE'})
        self.assertIn('subject', self.read())
        grants = lambda: self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0]
        self.assertEqual(grants(), 1)
        for revoked in ({'verifier'}, {'builder'}):  # trust changed after publication
            with self.subTest(revoked=revoked), self.assertRaises(LookupError):
                self.read(revoked=revoked)
        self.assertEqual(grants(), 1)
        self.assertEqual(self.diagnostic('real')['disposition'], 'CONTRADICTION_PENDING')  # recorded after publish
        with self.assertRaises(LookupError):
            self.read()
        self.assertEqual(grants(), 1)

    def test_retrieved_bundle_is_rejected_after_revocation_or_frontier_advance(self):
        self.assertEqual(self.publish(), {'status': 'PUBLISHED_FIXTURE'})
        packet = self.read()
        encoded = {key: base64.b64encode(value).decode('ascii') for key, value in packet.items()}
        args = dict(expected_task=self.fx.task, expected_recipient='reviewer', trusted_builders=self.builder_trust,
                    excluded_keys=self.fx.excluded)
        verify_fixture_bundle(encoded, **args)
        verify_fixture_bundle(encoded, **args, current_frontier=(0, 0), revoked={'someone-else'})
        with self.assertRaises(ValueError):
            verify_fixture_bundle(encoded, **args, revoked={'builder'})
        with self.assertRaises(ValueError):
            verify_fixture_bundle(encoded, **args, current_frontier=(1, 1))


if __name__ == "__main__":
    unittest.main()
