"""Focused regression tests for Section 1 (Issues 1.1–1.5): Submission, Pipeline, Mailbox, Replay, Transport."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from assisted_gate_support import signed_t060_gate
from forgeproof.authority.assisted_gate import AssistedGateInputs, evaluate_assisted_gate
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.build.fixture import BASE
from forgeproof.controller.assisted_import import AssistedImportController
from forgeproof.controller.attempt import FakeAttempt
from forgeproof.controller.pipeline import FixturePipeline
from forgeproof.controller.submit import SubmitController
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.delivery.reads import read_fixture_packet
from forgeproof.gateway.fake import FakeGateway
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.sqlite import open_store
from forgeproof.transport.unix import MAX_FRAME, FixtureSocketServer, fixture_call
from test_fixture_receipts import DRIVER

ROOT = Path(__file__).resolve().parents[1]

FAILING_DRIVER = (
    b"import sys\n"
    b"print('forced fail', file=sys.stderr)\n"
    b"sys.exit(1)\n"
)


class _Signer:
    def __init__(self, seed: bytes):
        self._seed = seed
        self.public = ed25519_public_key_from_private(seed)

    def sign(self, data: bytes) -> bytes:
        return ed25519_sign(self._seed, data)


def _make_fixture_keys():
    priv = {name: _Signer(bytes([idx]) * 32) for idx, name in enumerate(("owner", "controller", "verifier", "builder"), 1)}
    pub = {name: s.public for name, s in priv.items()}
    return priv, pub


def _signed_doc(priv, who: str, purpose: str, body: dict) -> SignedDocument:
    return SignedDocument(body, who, priv[who].sign(signing_bytes(purpose, body)))


def _make_verifier_receipt(
    priv_key: bytes,
    *,
    signer_key_id: str,
    task: str,
    subject: str,
    criterion: str,
    outcome: str = "PASS",
    build_digest: str | None = None,
    receipt_id: str = "rcpt-1",
) -> WitnessedReceipt:
    body = {"task": task, "subject": subject, "criterion": criterion, "outcome": outcome}
    if build_digest is not None:
        body["build_digest"] = build_digest
    sig = ed25519_sign(priv_key, b"forgeproof.receipt.v1\x00" + canonical_json(body))
    return WitnessedReceipt(receipt_id=receipt_id, signer_key_id=signer_key_id, body=body, signature=sig)


class Section1SubmissionAndMailboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _setup_pipeline_env(self, *, drivers=None, after_stage_hook=None, policy_scope=None):
        repo = self.root / "repo.git"
        if not repo.exists():
            subprocess.run(
                ["git", "clone", "-q", "--bare", "-b", "main", str(ROOT / "fixtures/reference/base.bundle"), str(repo)],
                check=True,
            )
        priv, pub = _make_fixture_keys()
        scope = policy_scope if policy_scope is not None else ["next_integer.py"]
        policy = _signed_doc(priv, "owner", "policy", {"repository": "fixture", "scope": scope, "criteria": ["successor"]})
        grant = _signed_doc(
            priv,
            "owner",
            "fixture_grant",
            {
                "repository": "fixture",
                "base": BASE,
                "ref": "refs/heads/main",
                "target": "linux-x86_64",
                "read_scope": ["next_integer.py"],
                "write_scope": ["next_integer.py"],
            },
        )
        store = BlobStore(self.root / "blobs")
        db_path = self.root / "controller.db"
        db = open_store(db_path)
        patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        drv = drivers if drivers is not None else {"positive": DRIVER}
        drv_sha = hashlib.sha256(drv["positive"]).hexdigest()

        def plan_factory(task_id: str, state: dict) -> SignedDocument:
            body = {
                "task": task_id,
                "repository": "fixture",
                "base": BASE,
                "contract": f"contract-{state['contract_version']}",
                "plan": f"plan-{state['plan_version']}",
                "criteria": [
                    {
                        "id": "successor",
                        "description": "public positive case",
                        "driver": "positive",
                        "driver_sha256": drv_sha,
                        "assurance": "A2",
                        "repetitions": 1,
                        "freshness": "fresh-invocation",
                    }
                ],
            }
            return _signed_doc(priv, "owner", "verification_plan", body)

        pipeline = FixturePipeline(
            repository_path=repo,
            base_bundle=(ROOT / "fixtures/reference/base.bundle").read_bytes(),
            store=store,
            builder_id="builder",
            builder_sign=priv["builder"].sign,
            trusted_builders={"builder": pub["builder"]},
            verifier_id="verifier",
            verifier_sign=priv["verifier"].sign,
            trusted_verifiers={"verifier": pub["verifier"]},
            drivers=drv,
            signed_plan_factory=plan_factory,
            recipients={"fixture-owner": "fixture-owner"},
            repositories={"fixture": repo},
            output_parent=self.root,
            clock=lambda: 1000,
            after_stage_hook=after_stage_hook,
        )
        ctrl = SubmitController(
            db,
            repositories={"fixture-owner": {"fixture"}},
            policy=policy,
            delegation=None,
            keys=pub,
            owners={"owner"},
            controllers={"controller"},
            controller="controller",
            sign=priv["controller"].sign,
            release="offline-fixture",
            clock=lambda: 1000,
            fixture_grant=grant,
            attempt=FakeAttempt(store, FakeGateway(), patch),
            pipeline=pipeline,
        )
        return ctrl, db, db_path, store, priv, pub, repo, policy, grant, patch, plan_factory

    def test_1_1_recoverable_pipeline_publishes_and_recovers_after_crash(self):
        # 1) Crash right after BuiltState, reopen fresh DB/controller, and recover via Unix socket.
        crash_once = {"hit": False}

        def crash_after_build(stage: str, _task: str):
            if stage == "BuiltState" and not crash_once["hit"]:
                crash_once["hit"] = True
                raise RuntimeError("simulated crash after BuiltState")

        ctrl, db, db_path, store, priv, pub, repo, policy, grant, patch, plan_factory = self._setup_pipeline_env(
            after_stage_hook=crash_after_build
        )
        req = {
            "repository": "fixture",
            "text": "produce verified packet",
            "scope": ["next_integer.py"],
            "criteria": ["successor"],
            "route": "fake",
        }
        with self.assertRaises(RuntimeError):
            ctrl.submit("fixture-owner", "intent-recover", req)

        row = db.execute("SELECT task_id FROM submissions WHERE intent=?", ("intent-recover",)).fetchone()
        self.assertIsNotNone(row)
        task_id = row[0]
        # Verify BuiltState was durably persisted before crash.
        st = ctrl.status("fixture-owner", task_id)
        self.assertEqual(st["record"]["type"], "BuiltState")
        db.close()

        # Reopen controller cleanly without crash hook and recover over Unix socket!
        db2 = open_store(db_path)
        pipeline2 = FixturePipeline(
            repository_path=repo,
            base_bundle=(ROOT / "fixtures/reference/base.bundle").read_bytes(),
            store=store,
            builder_id="builder",
            builder_sign=priv["builder"].sign,
            trusted_builders={"builder": pub["builder"]},
            verifier_id="verifier",
            verifier_sign=priv["verifier"].sign,
            trusted_verifiers={"verifier": pub["verifier"]},
            drivers={"positive": DRIVER},
            signed_plan_factory=plan_factory,
            recipients={"fixture-owner": "fixture-owner"},
            repositories={"fixture": repo},
            output_parent=self.root,
            clock=lambda: 1000,
        )
        ctrl2 = SubmitController(
            db2,
            repositories={"fixture-owner": {"fixture"}},
            policy=policy,
            delegation=None,
            keys=pub,
            owners={"owner"},
            controllers={"controller"},
            controller="controller",
            sign=priv["controller"].sign,
            release="offline-fixture",
            clock=lambda: 1000,
            fixture_grant=grant,
            attempt=FakeAttempt(store, FakeGateway(), patch),
            pipeline=pipeline2,
        )
        sock_dir = self.root / "sock"
        sock_dir.mkdir(mode=0o700)
        sock_path = sock_dir / "ctrl.sock"
        def _packet_reader(p, t):
            raw_bundle = read_fixture_packet(
                db2, store, t, p, authorize=lambda r, _t: r == "fixture-owner", clock=lambda: 1000
            )
            return {k: base64.b64encode(v).decode("ascii") for k, v in raw_bundle.items()}

        server = FixtureSocketServer(
            sock_path,
            ctrl2,
            principal="fixture-owner",
            allowed_uid=os.geteuid(),
            packet_reader=_packet_reader,
        )
        results: dict[str, dict] = {}

        def _client():
            results["rec"] = fixture_call(sock_path, {"version": 1, "op": "recover", "params": {"task": task_id}})
            results["fetched"] = fixture_call(sock_path, {"version": 1, "op": "fetch", "params": {"task": task_id}})

        t = threading.Thread(target=_client, daemon=True)
        t.start()
        try:
            server.serve_once()
            server.serve_once()
            t.join(timeout=5)
            self.assertTrue(results["rec"]["ok"])
            self.assertEqual(results["rec"]["result"]["status"], "PUBLISHED_FIXTURE")
            self.assertTrue(results["fetched"]["ok"])
            manifest = json.loads(base64.b64decode(results["fetched"]["result"]["manifest"]))
            self.assertEqual(manifest["body"]["task"], task_id)
        finally:
            t.join(timeout=5)
            server.close()
            db2.close()

    def test_1_1_negative_failing_verification_records_durable_hold(self):
        ctrl, db, *_ = self._setup_pipeline_env(drivers={"positive": FAILING_DRIVER})
        try:
            req = {
                "repository": "fixture",
                "text": "failing verifier",
                "scope": ["next_integer.py"],
                "criteria": ["successor"],
                "route": "fake",
            }
            res = ctrl.submit("fixture-owner", "intent-fail", req)
            self.assertNotEqual(res["pipeline"]["status"], "PUBLISHED_FIXTURE")
            st = ctrl.status("fixture-owner", res["task"])
            self.assertEqual(st["record"]["type"], "DecisionState")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM fixture_packets").fetchone()[0], 0)
        finally:
            db.close()

    def test_1_2_journaled_mailbox_requires_verified_receipts_and_trusted_target_observer(self):
        blobs = BlobStore(self.root / "s12_blobs")
        now = [1000.0]
        clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
        journal = AuthorityJournal(
            self.root / "s12_j" / "journal.jsonl",
            self.root / "s12_w" / "witness.json",
            blobs,
            clock=lambda: now[0],
            require_distinct_witness_domain=True,
        )
        proj = AuthorityProjection(self.root / "s12.db", journal)
        trust = TrustCustodian(journal, proj, require_authenticated_custodian=False)
        leases = LeaseManager(journal, proj, clock)
        evidence = EvidenceLedger(journal, proj)

        v_priv, v_pub = ed25519_generate_keypair()
        trust.enroll_key(
            custodian_id="cust-1",
            key_id="verifier-a",
            role="verifier",
            public_key=v_pub,
            operation_key="enr-v",
        )
        journal.mint_incarnation("boot", reason="t12")
        inc = journal.current_incarnation()
        journal.append(
            "CONTRACT_ADMITTED",
            "t12",
            "admit:t12",
            {
                "repository": "repo",
                "principal": "alice",
                "release": "rel-1",
                "epoch_id": "ep-1",
                "deadline": 2000,
                "scope": ["a.py"],
                "criteria": ["c1", "c2"],
            },
            incarnation=inc,
        )
        proj.replay()
        leases.issue_lease(
            lease_id="l-12",
            task="t12",
            epoch_id="ep-1",
            workload="w",
            incarnation=inc,
            generation=1,
            request_deadline_s=1800,
            lease_deadline_s=1800,
            operation_key="lease-12",
        )
        target_state = {"status": "STALE"}
        mailbox = JournaledMailbox(
            journal,
            proj,
            leases,
            evidence,
            trust=trust,
            target_observer=lambda _t, _s: target_state["status"],
            require_verified_evidence=True,
        )
        blob = blobs.seal(blobs.stage(b"packet-body"))
        subj = "a" * 64
        common = dict(
            task="t12",
            packet_id="pkt-12",
            recipient="alice",
            manifest_blob=blob,
            subject=subj,
            expected_trust_revision=proj.trust_revision(),
            expected_contract_version=1,
            expected_plan_version=1,
            expected_evidence_revision=0,
            epoch_id="ep-1",
            incarnation=inc,
            lease_id="l-12",
            access_until_s=1900,
            # Caller attempts to spoof verdict_covered=True and target_status="MATCHED_AT_OBSERVATION":
            verdict_covered=True,
            target_status="MATCHED_AT_OBSERVATION",
        )

        # Missing receipts -> denied despite verdict_covered=True
        r1 = mailbox.publish(operation_key="pub-no-rcpt", **common)
        self.assertEqual(r1.status, "HOLD_COVERAGE")

        # A validly signed receipt from a currently valid key is not enough: issuance must be independently witnessed.
        unwitnessed = _make_verifier_receipt(v_priv, signer_key_id="verifier-a", task="t12", subject=subj, criterion="c1", receipt_id="r-unw")
        unwitnessed_c2 = _make_verifier_receipt(v_priv, signer_key_id="verifier-a", task="t12", subject=subj, criterion="c2", receipt_id="r-unw2")
        r0 = mailbox.publish(operation_key="pub-unwitnessed", receipts=(unwitnessed, unwitnessed_c2), **common)
        self.assertEqual((r0.status, "witnessed" in r0.reason), ("HOLD_COVERAGE", True))

        # Partial coverage (only c1) -> denied
        rcpt_c1 = trust.witness_receipt(
            _make_verifier_receipt(v_priv, signer_key_id="verifier-a", task="t12", subject=subj, criterion="c1", receipt_id="r1"),
            operation_key="w-r1")
        r2 = mailbox.publish(operation_key="pub-partial", receipts=(rcpt_c1,), **common)
        self.assertEqual(r2.status, "HOLD_COVERAGE")

        # Wrong subject on c2 -> denied
        rcpt_bad_subj = trust.witness_receipt(
            _make_verifier_receipt(v_priv, signer_key_id="verifier-a", task="t12", subject="b" * 64, criterion="c2", receipt_id="r2b"),
            operation_key="w-r2b")
        r3 = mailbox.publish(operation_key="pub-wrong-subj", receipts=(rcpt_c1, rcpt_bad_subj), **common)
        self.assertEqual(r3.status, "HOLD_COVERAGE")

        # Valid receipts but trusted target_observer reports STALE -> denied despite spoofed target_status
        rcpt_c2 = trust.witness_receipt(
            _make_verifier_receipt(v_priv, signer_key_id="verifier-a", task="t12", subject=subj, criterion="c2", receipt_id="r2"),
            operation_key="w-r2")
        r4 = mailbox.publish(operation_key="pub-stale-target", receipts=(rcpt_c1, rcpt_c2), **common)
        self.assertEqual(r4.status, "HOLD_TARGET")

        # Valid receipts + trusted target_observer MATCHED_AT_OBSERVATION -> PUBLISHED
        target_state["status"] = "MATCHED_AT_OBSERVATION"
        r5 = mailbox.publish(operation_key="pub-ok", receipts=(rcpt_c1, rcpt_c2), **common)
        self.assertEqual(r5.status, "PUBLISHED")
        proj.close()

    def test_1_3_fenced_reads_enforce_trusted_observer_typed_denials_and_withdrawal_notice(self):
        blobs = BlobStore(self.root / "s13_blobs")
        now = [1000.0]
        clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
        journal = AuthorityJournal(
            self.root / "s13_j" / "journal.jsonl",
            self.root / "s13_w" / "witness.json",
            blobs,
            clock=lambda: now[0],
            require_distinct_witness_domain=True,
        )
        proj = AuthorityProjection(self.root / "s13.db", journal)
        trust = TrustCustodian(journal, proj, require_authenticated_custodian=False)
        leases = LeaseManager(journal, proj, clock)
        evidence = EvidenceLedger(journal, proj)
        v_priv, v_pub = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="c", key_id="v1", role="verifier", public_key=v_pub, operation_key="enr-v1")
        journal.mint_incarnation("boot", reason="t13")
        inc = journal.current_incarnation()
        journal.append(
            "CONTRACT_ADMITTED",
            "t13",
            "admit:t13",
            {"repository": "r", "principal": "alice", "release": "rel-1", "epoch_id": "ep-1", "deadline": 2000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=inc,
        )
        proj.replay()
        leases.issue_lease(
            lease_id="l-13", task="t13", epoch_id="ep-1", workload="w", incarnation=inc, generation=1,
            request_deadline_s=1800, lease_deadline_s=1800, operation_key="l13",
        )
        target_state = {"status": "MATCHED_AT_OBSERVATION"}
        mailbox = JournaledMailbox(
            journal, proj, leases, evidence,
            trust=trust, target_observer=lambda _t, _s: target_state["status"], require_verified_evidence=True,
        )
        blob = blobs.seal(blobs.stage(b"manifest-13"))
        subj = "c" * 64
        rcpt = trust.witness_receipt(
            _make_verifier_receipt(v_priv, signer_key_id="v1", task="t13", subject=subj, criterion="c1"),
            operation_key="w-t13")
        pub = mailbox.publish(
            task="t13", packet_id="pkt-13", recipient="alice", manifest_blob=blob, subject=subj,
            expected_trust_revision=proj.trust_revision(), expected_contract_version=1, expected_plan_version=1,
            expected_evidence_revision=0, epoch_id="ep-1", incarnation=inc, lease_id="l-13",
            access_until_s=1500, operation_key="pub-13", receipts=(rcpt,),
        )
        self.assertEqual(pub.status, "PUBLISHED")

        reader = FencedMailboxReader(
            journal, proj, blobs,
            clock=lambda: now[0], acl_check=lambda r, _t: r == "alice",
            target_observer=lambda _t, _s: target_state["status"],
            require_trusted_target_observer=True,
        )
        # Trusted observer says DRIFTED -> denied even if caller spoofs MATCHED_AT_OBSERVATION.
        target_state["status"] = "DRIFTED"
        with self.assertRaises(PacketReadDeniedError) as ctx:
            reader.read_packet(task="t13", recipient="alice", target_observation_status="MATCHED_AT_OBSERVATION")
        self.assertEqual(ctx.exception.code, "TARGET_UNFRESH")

        # Interrupted read dispatch after READ_DISPATCHED still registers recipient for withdrawal notices.
        target_state["status"] = "MATCHED_AT_OBSERVATION"
        def abort_before_bytes(_dispatch_id: str):
            raise RuntimeError("client disconnected mid-stream")

        with self.assertRaises(RuntimeError):
            reader.read_packet(task="t13", recipient="alice", before_bytes_hook=abort_before_bytes)
        self.assertIn("alice", reader.dispatched_recipients("pkt-13"))

        # Expiry produces typed EXPIRED denial code.
        now[0] = 1600.0
        with self.assertRaises(PacketReadDeniedError) as exp_ctx:
            reader.read_packet(task="t13", recipient="alice")
        self.assertEqual(exp_ctx.exception.code, "EXPIRED")

        # Withdrawal produces typed WITHDRAWN denial code.
        now[0] = 1100.0
        mailbox.withdraw(task="t13", packet_id="pkt-13", reason="retracted", operation_key="wd-13")
        with self.assertRaises(PacketReadDeniedError) as wd_ctx:
            reader.read_packet(task="t13", recipient="alice")
        self.assertEqual(wd_ctx.exception.code, "WITHDRAWN")
        proj.close()

    def test_1_4_bounded_paginated_replay_handles_large_history_over_unix_socket(self):
        priv, pub = _make_fixture_keys()
        policy = _signed_doc(priv, "owner", "policy", {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]})
        db = open_store(self.root / "s14.db")
        ctrl = SubmitController(
            db, repositories={"alice": {"fixture"}}, policy=policy, delegation=None,
            keys=pub, owners={"owner"}, controllers={"controller"}, controller="controller",
            sign=priv["controller"].sign, release="r1", clock=lambda: 100,
        )
        task = ctrl.submit("alice", "init", {"repository": "fixture", "text": "start", "scope": ["next_integer.py"], "criteria": ["successor"], "route": "fake"})["task"]
        # Append 60 steering events (~2.5 KiB each -> >150 KiB total transcript, well above MAX_FRAME=65536).
        for idx in range(60):
            ctrl.steer("alice", task, f"steer-{idx}", idx, f"msg-{idx}:" + ("x" * 2400))

        sock_dir = self.root / "s14_sock"
        sock_dir.mkdir(mode=0o700)
        sock_path = sock_dir / "ctrl.sock"
        server = FixtureSocketServer(sock_path, ctrl, principal="alice", allowed_uid=os.geteuid())

        seen_sequences: list[int] = []
        pages = [0]
        client_error: list[BaseException] = []
        done = threading.Event()

        def _client():
            try:
                cursor = 0
                while True:
                    resp = fixture_call(
                        sock_path,
                        {"version": 1, "op": "replay", "params": {"task": task, "cursor": cursor, "limit": 20, "compact": True}},
                    )
                    self.assertTrue(resp["ok"], resp)
                    raw_len = len(canonical_json(resp)) + 1
                    self.assertLessEqual(raw_len, MAX_FRAME)
                    result = resp["result"]
                    pages[0] += 1
                    for ev in result["events"]:
                        seen_sequences.append(ev["sequence"])
                    cursor = result["cursor"]
                    if not result["has_more"]:
                        break
            except BaseException as exc:
                client_error.append(exc)
            finally:
                done.set()

        t = threading.Thread(target=_client, daemon=True)
        t.start()
        try:
            server.socket.settimeout(0.2)
            while not done.is_set():
                try:
                    server.serve_once()
                except TimeoutError:
                    continue
            t.join(timeout=5)
            if client_error:
                raise client_error[0]
            self.assertGreater(pages[0], 1)
            self.assertEqual(len(seen_sequences), 61)  # 1 submit + 60 steers
            self.assertEqual(seen_sequences, sorted(seen_sequences))
        finally:
            t.join(timeout=5)
            server.close()
            db.close()

    def test_1_5_unix_socket_and_cli_expose_amend_continue_epoch_and_assisted_import(self):
        priv, pub = _make_fixture_keys()
        policy = _signed_doc(
            priv, "owner", "policy",
            {"repository": "fixture", "scope": ["next_integer.py", "notes.txt"], "criteria": ["successor"]},
        )
        db = open_store(self.root / "s15.db")
        now = [100]
        ctrl = SubmitController(
            db, repositories={"alice": {"fixture"}}, policy=policy, delegation=None,
            keys=pub, owners={"owner"}, controllers={"controller"}, controller="controller",
            sign=priv["controller"].sign, release="r1", clock=lambda: now[0],
        )
        submitted = ctrl.submit(
            "alice", "s15",
            {"repository": "fixture", "text": "task", "scope": ["next_integer.py", "notes.txt"], "criteria": ["successor"], "route": "fake"},
        )
        task, old_epoch = submitted["task"], submitted["epoch"]

        # Set up assisted importer backend.
        blobs = BlobStore(self.root / "s15_blobs")
        aj = AuthorityJournal(
            self.root / "s15_j" / "j.jsonl",
            self.root / "s15_w" / "w.json",
            blobs,
            clock=lambda: 1000.0,
            require_distinct_witness_domain=True,
        )
        ap = AuthorityProjection(self.root / "s15_ap.db", aj)
        aj.mint_incarnation("boot", reason="s15")
        aj.append(
            "CONTRACT_ADMITTED", task, f"admit:{task}",
            {"repository": "fixture", "principal": "alice", "release": "r1", "epoch_id": old_epoch, "deadline": 2000, "scope": ["next_integer.py"], "criteria": ["successor"]},
            incarnation=aj.current_incarnation(),
        )
        ap.replay()
        ledger, gate = signed_t060_gate(aj, ap, model="claude-haiku-4-5-20251001", owner="alice")
        importer = AssistedImportController(aj, ap, blobs, ledger)

        def assisted_cb(principal, **kwargs):
            if principal != "alice":
                raise PermissionError("denied")
            res = importer.import_patch(gate=gate, **kwargs)
            return {
                "import_id": res.import_id,
                "execution_mode": res.execution_mode,
                "patch_digest": res.patch_digest,
            }

        sock_dir = self.root / "s15_sock"
        sock_dir.mkdir(mode=0o700)
        sock_path = sock_dir / "ctrl.sock"
        server = FixtureSocketServer(
            sock_path, ctrl, principal="alice", allowed_uid=os.geteuid(), assisted_importer=assisted_cb
        )
        done = threading.Event()
        client_error: list[BaseException] = []

        def _client():
            try:
                # 1) Signed amendment over Unix socket
                amend_body = {"task": task, "expected_version": 0, "expected_contract_version": 1, "changes": {"scope": ["next_integer.py"]}}
                amend_sig = priv["owner"].sign(signing_bytes("amendment", amend_body)).hex()
                amend_params = {
                    "task": task, "intent": "amend-1", "expected_version": 0,
                    "document": {"body": amend_body, "signer": "owner", "signature": amend_sig},
                }
                r_amend = fixture_call(sock_path, {"version": 1, "op": "amend", "params": amend_params})
                self.assertTrue(r_amend["ok"], r_amend)
                self.assertEqual(r_amend["result"]["contract_version"], 2)
                # Stale expected_version denied
                r_stale = fixture_call(sock_path, {"version": 1, "op": "amend", "params": {**amend_params, "intent": "amend-stale"}})
                self.assertFalse(r_stale["ok"])

                # 2) Signed continuation over CLI
                cont_body = {
                    "task": task, "expected_version": 1, "previous_epoch": old_epoch,
                    "epoch": "ep-cont-1", "deadline": "1970-01-01T00:03:20Z", "max_actions": 3,
                }
                cont_sig = priv["owner"].sign(signing_bytes("continuation", cont_body)).hex()
                cont_payload = json.dumps({
                    "task": task, "intent": "cont-1", "expected_version": 1,
                    "document": {"body": cont_body, "signer": "owner", "signature": cont_sig},
                })
                cli_cont = subprocess.run(
                    [sys.executable, "-m", "forgeproof.transport.cli", "--socket", str(sock_path), "action", "--action", "continue_epoch"],
                    input=cont_payload, text=True, capture_output=True, check=False,
                )
                self.assertEqual(cli_cont.returncode, 0, cli_cont.stderr)
                self.assertTrue(json.loads(cli_cont.stdout)["ok"])

                # 3) Assisted import over CLI
                import_payload = json.dumps({
                    "task": task, "expected_task": task,
                    "base_oid": "a" * 40, "expected_base_oid": "a" * 40,
                    "patch_b64": base64.b64encode(b"diff --git a/next_integer.py b/next_integer.py\n").decode("ascii"),
                    "observed_model": "claude-haiku-4-5-20251001",
                    "profile_id": "assisted-haiku-local",
                    "operation_key": "imp-cli-1",
                    "opaque_usage": True,
                })
                cli_imp = subprocess.run(
                    [sys.executable, "-m", "forgeproof.transport.cli", "--socket", str(sock_path), "action", "--action", "assisted_import"],
                    input=import_payload, text=True, capture_output=True, check=False,
                )
                self.assertEqual(cli_imp.returncode, 0, cli_imp.stderr)
                imp_out = json.loads(cli_imp.stdout)
                self.assertTrue(imp_out["ok"])
                self.assertEqual(imp_out["result"]["execution_mode"], "assisted_import")
            except BaseException as exc:
                client_error.append(exc)
            finally:
                done.set()

        t = threading.Thread(target=_client, daemon=True)
        t.start()
        try:
            server.socket.settimeout(0.2)
            while not done.is_set():
                try:
                    server.serve_once()
                except TimeoutError:
                    continue
            t.join(timeout=5)
            if client_error:
                raise client_error[0]
        finally:
            t.join(timeout=5)
            server.close()
            ap.close()
            db.close()


if __name__ == "__main__":
    unittest.main()
