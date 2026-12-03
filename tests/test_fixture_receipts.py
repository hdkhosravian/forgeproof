"""Synthetic receipt signing over actual fixture driver invocations."""
import hashlib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.verify.invoke import FixtureVerifier
from forgeproof.verify.receipts import FixtureReceiptIssuer, verify_fixture_receipt
import test_obligations as obligation_fixtures

# A public positive-case fixture, not the private reference criterion or oracle.
DRIVER = b'''import subprocess, sys
result = subprocess.run([sys.executable, "-I", "-S", sys.argv[1], "4"], capture_output=True, timeout=3)
ok = result.returncode == 0 and result.stdout == b"5\\n"
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
'''


class FixtureReceiptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        obligation_fixtures.ObligationTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        obligation_fixtures.ObligationTest.tearDownClass()

    def setUp(self):
        self.fixture = obligation_fixtures.ObligationTest("runTest")
        self.fixture.setUp()
        self.fixture.drivers = {"positive-driver": DRIVER}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["positive"]}
        self.fixture.policy = self.fixture.signed("owner", "policy", policy)
        self.plan = {"task": "task-1", "repository": "fixture", "base": obligation_fixtures.BASE,
                     "contract": "contract-1", "plan": "plan-1", "criteria": [
                         {"id": "positive", "description": "public positive case", "driver": "positive-driver",
                          "driver_sha256": hashlib.sha256(DRIVER).hexdigest(), "assurance": "A2",
                          "repetitions": 1, "freshness": "fresh-invocation"}]}
        class _Signer:
            def __init__(self, seed):
                self._seed = seed
            def sign(self, data):
                return ed25519_sign(self._seed, data)
        self.private = _Signer(bytes([3]) * 32)
        public = ed25519_public_key_from_private(bytes([3]) * 32)
        self.trust = {"verifier": public}
        self.revoked = set()
        self.excluded = tuple(self.fixture.keys.values())
        self.calls = []
        self.verifier = FixtureVerifier(self.fixture.store)
        def sign(data):
            self.calls.append(data)
            return self.private.sign(data)
        self.issuer = FixtureReceiptIssuer(self.verifier, signer="verifier", sign=sign,
                                          trusted_verifiers=self.trust, revoked=self.revoked,
                                          excluded_keys=self.excluded, policy=self.fixture.policy, delegation=None,
                                          keys=self.fixture.keys, owners={"owner"}, controllers={"controller"},
                                          drivers=self.fixture.drivers, task="task-1", repository="fixture",
                                          contract="contract-1", plan="plan-1")

    def issue(self, plan=None):
        signed = self.fixture.signed("owner", "verification_plan", plan or self.plan)
        return self.issuer.issue(signed, self.fixture.observation, "positive")

    def verify(self, receipt, obligation, **overrides):
        arguments = {"trusted_verifiers": self.trust, "revoked": self.revoked, "excluded_keys": self.excluded}
        arguments.update(overrides)
        return verify_fixture_receipt(receipt, obligation, **arguments)

    def test_receipt_signs_exact_real_invocation(self):
        result = self.issue()
        self.assertEqual(result.observation.outcome, "PASS")
        self.assertIsNotNone(result.receipt)
        self.assertEqual(self.verify(result.receipt, result.obligation), result.observation)
        self.assertEqual(result.observation.kind, "SUBJECT")
        self.assertEqual(len(self.calls), 1)
        self.assertNotIn(DRIVER, result.receipt.canonical)
        self.assertIn(b'UNWITNESSED_FIXTURE', result.receipt.canonical)

    def test_forgery_changed_identity_and_revocation_are_denied(self):
        result = self.issue()
        receipt, obligation = result.receipt, result.obligation
        variants = (replace(receipt, signature=bytes(64)),
                    replace(receipt, observation=replace(receipt.observation, challenge="0" * 64)),
                    replace(receipt, observation=replace(receipt.observation, subject_digest="0" * 64)),
                    replace(receipt, observation=replace(receipt.observation, kind="CONTROL", control_label="known-fix")))
        for altered in variants:
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                self.verify(altered, obligation)
        with self.assertRaises(ValueError):
            self.verify(receipt, replace(obligation, criterion="other"))
        with self.assertRaises(ValueError):
            self.verify(receipt, obligation, revoked={"verifier"})
        with self.assertRaises(ValueError):
            self.verify(receipt, obligation, trusted_verifiers={"verifier": self.fixture.keys["owner"]})
        with self.assertRaises(ValueError):
            self.verify(receipt, obligation, trusted_verifiers={"verifier": self.trust["verifier"], "alias": self.trust["verifier"]}, revoked={"alias"})

    def test_revocation_and_wrong_role_deny_before_driver_or_signer(self):
        self.revoked.add("verifier")
        with mock.patch.object(self.verifier, "_run_driver", side_effect=AssertionError("unexpected driver")) as run:
            with self.assertRaises(ValueError):
                self.issue()
            run.assert_not_called()
        self.assertEqual(self.calls, [])
        self.revoked.clear()
        self.issuer.trusted_verifiers["verifier"] = self.fixture.keys["owner"]
        with mock.patch.object(self.verifier, "_run_driver", side_effect=AssertionError("unexpected driver")) as run:
            with self.assertRaises(ValueError):
                self.issue()
            run.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_mismatched_observation_is_rejected_before_signing(self):
        actual = self.verifier.invoke
        def substitute(*args, **kwargs):
            return replace(actual(*args, **kwargs), subject_digest="0" * 64)
        with mock.patch.object(self.verifier, "invoke", side_effect=substitute):
            with self.assertRaises(ValueError):
                self.issue()
        self.assertEqual(self.calls, [])

    def test_infrastructure_failure_does_not_get_a_receipt(self):
        bad = b"print('not a driver protocol')\n"
        self.issuer.drivers["positive-driver"] = bad
        plan = {**self.plan, "criteria": [{**self.plan["criteria"][0], "driver_sha256": hashlib.sha256(bad).hexdigest()}]}
        result = self.issue(plan)
        self.assertEqual(result.observation.outcome, "INFRASTRUCTURE_FAILURE")
        self.assertIsNone(result.receipt)
        self.assertEqual(self.calls, [])

    def test_revocation_after_invocation_blocks_signing(self):
        actual = self.verifier.invoke
        def revoke_after(*args, **kwargs):
            result = actual(*args, **kwargs)
            self.revoked.add("verifier")
            return result
        with mock.patch.object(self.verifier, "invoke", side_effect=revoke_after):
            with self.assertRaises(ValueError):
                self.issue()
        self.assertEqual(self.calls, [])


class FixtureReceiptLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        obligation_fixtures.ObligationTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        obligation_fixtures.ObligationTest.tearDownClass()

    def setUp(self):
        import test_fake_attempt as fake_fixtures

        self.build = obligation_fixtures.ObligationTest("runTest")
        self.build.setUp()
        self.task_fixture = fake_fixtures.FakeAttemptTest("runTest")
        self.task_fixture.setUp()
        self.db = self.task_fixture.db
        self.service = self.task_fixture.service
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["positive"]}
        self.service.policy = self.task_fixture.sign("owner", "policy", policy)
        request = {**self.task_fixture.request, "criteria": ["positive"]}
        self.request = request
        self.service.attempt = self.task_fixture.attempt
        self.task = self.service.submit("alice", "submit", request)["task"]
        self.plan = {"task": self.task, "repository": "fixture", "base": obligation_fixtures.BASE,
                     "contract": "contract-1", "plan": "plan-1", "criteria": [
                         {"id": "positive", "description": "public positive case", "driver": "positive-driver",
                          "driver_sha256": hashlib.sha256(DRIVER).hexdigest(), "assurance": "A2",
                          "repetitions": 1, "freshness": "fresh-invocation"}]}
        class _Signer:
            def __init__(self, seed):
                self._seed = seed
            def sign(self, data):
                return ed25519_sign(self._seed, data)
        self.private = _Signer(bytes([3]) * 32)
        public = ed25519_public_key_from_private(bytes([3]) * 32)
        self.trust, self.revoked = {"verifier": public}, set()
        self.excluded = tuple(self.service.keys.values())
        self.verifier = FixtureVerifier(self.build.store)
        self.issuer = FixtureReceiptIssuer(self.verifier, signer="verifier", sign=self.private.sign,
                                          trusted_verifiers=self.trust, revoked=self.revoked,
                                          excluded_keys=self.excluded, policy=self.service.policy, delegation=None,
                                          keys=self.service.keys, owners={"owner"}, controllers={"controller"},
                                          drivers={"positive-driver": DRIVER}, task=self.task, repository="fixture",
                                          contract="contract-1", plan="plan-1")

    def tearDown(self):
        self.task_fixture.tearDown()

    def issue(self):
        signed = self.task_fixture.sign("owner", "verification_plan", self.plan)
        return self.issuer.issue(signed, self.build.observation, "positive")

    def accept(self, receipt, obligation, db=None):
        from forgeproof.verify.receipts import accept_fixture_receipt
        return accept_fixture_receipt(db or self.db, receipt, obligation, trusted_verifiers=self.trust,
                                      revoked=self.revoked, excluded_keys=self.excluded)

    def count(self, obligation):
        from forgeproof.verify.receipts import count_fixture_receipts
        return count_fixture_receipts(self.db, obligation, trusted_verifiers=self.trust,
                                      revoked=self.revoked, excluded_keys=self.excluded)

    def test_receipt_replay_and_normal_attempt_completion(self):
        result = self.issue()
        self.assertEqual(result.observation.outcome, "PASS")
        self.assertTrue(self.accept(result.receipt, result.obligation))
        self.assertFalse(self.accept(result.receipt, result.obligation))
        self.assertEqual(self.count(result.obligation), 1)
        completed = self.service.complete_fake_attempt("alice", self.task, "complete", 1)
        self.assertEqual(completed["version"], 2)
        self.assertEqual(self.service.complete_fake_attempt("alice", self.task, "complete", 1), completed)
        self.assertEqual(self.db.execute("SELECT status FROM candidates WHERE task=?", (self.task,)).fetchone()[0], "COMPLETED")
        self.assertEqual(self.count(result.obligation), 1)
        self.assertEqual(self.service.submit("alice", "submit", self.request)["task"], self.task)
        self.assertEqual(self.task_fixture.gateway.dispatch_count, 1)
        self.assertFalse(self.accept(result.receipt, result.obligation))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM fixture_receipts").fetchone()[0], 1)

    def test_revoked_or_forged_receipt_is_denied_without_new_row(self):
        result = self.issue()
        self.assertTrue(self.accept(result.receipt, result.obligation))
        with self.assertRaises(ValueError):
            self.accept(replace(result.receipt, signature=bytes(64)), result.obligation)
        with self.assertRaises(ValueError):
            self.accept(replace(result.receipt, observation=replace(result.observation, assurance="A1")), result.obligation)
        self.revoked.add("verifier")
        with self.assertRaises(ValueError):
            self.accept(result.receipt, result.obligation)
        with self.assertRaises(ValueError):
            self.count(result.obligation)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM fixture_receipts").fetchone()[0], 1)
        self.revoked.clear()
        self.assertEqual(self.count(result.obligation), 1)

    def test_concurrent_replay_commits_one_invocation(self):
        import concurrent.futures
        import threading
        from forgeproof.storage.sqlite import open_store

        result = self.issue()
        path = Path(self.task_fixture.temp.name) / "state.db"
        barrier = threading.Barrier(2, timeout=5)
        def writer():
            db = open_store(path)
            try:
                barrier.wait()
                return self.accept(result.receipt, result.obligation, db=db)
            finally:
                db.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(writer) for _ in range(2)]
            outcomes = [future.result(timeout=10) for future in futures]
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.count(result.obligation), 1)

    def resign_with_observation(self, receipt, **changes):
        from dataclasses import asdict
        from forgeproof.authority.policy import signing_bytes
        from forgeproof.core.canonical import canonical_json
        from forgeproof.core.records import canonical_record
        from forgeproof.verify.receipts import _receipt_body

        observed = replace(receipt.observation, **changes)
        identity = asdict(observed)
        identity.pop("observation_digest")
        digest = hashlib.sha256(b"forgeproof.fixture-observation.v1\0" + canonical_json(identity)).hexdigest()
        observed = replace(observed, observation_digest=digest)
        envelope = {"type": "CheckReceipt", "version": 1, "body": _receipt_body(observed, receipt.signer)}
        canonical, identity_digest = canonical_record(canonical_json(envelope))
        return replace(receipt, canonical=canonical, digest=identity_digest, observation=observed,
                       signature=self.private.sign(signing_bytes("check_receipt", envelope)))

    def test_conflicting_invocation_and_reused_challenge_do_not_add_credit(self):
        from forgeproof.storage.sqlite import StateConflict

        result = self.issue()
        self.assertTrue(self.accept(result.receipt, result.obligation))
        conflicting = self.resign_with_observation(result.receipt, outcome="FAIL")
        with self.assertRaises(StateConflict):
            self.accept(conflicting, result.obligation)
        reused_challenge = self.resign_with_observation(result.receipt, invocation="f" * 32)
        with self.assertRaises(StateConflict):
            self.accept(reused_challenge, result.obligation)
        signed_control = self.resign_with_observation(result.receipt, kind="CONTROL", control_label="known-fix")
        with self.assertRaises(ValueError):
            self.accept(signed_control, result.obligation)
        self.assertEqual(self.count(result.obligation), 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM fixture_receipts").fetchone()[0], 1)

    def test_signed_failure_is_recorded_but_gives_no_pass_credit(self):
        driver = DRIVER.replace(b'b"5\\n"', b'b"999\\n"')
        self.assertNotEqual(driver, DRIVER)
        self.issuer.drivers["positive-driver"] = driver
        plan = {**self.plan, "criteria": [{**self.plan["criteria"][0], "description": "intentionally failing fixture",
                                          "driver_sha256": hashlib.sha256(driver).hexdigest()}]}
        signed = self.task_fixture.sign("owner", "verification_plan", plan)
        result = self.issuer.issue(signed, self.build.observation, "positive")
        self.assertEqual(result.observation.outcome, "FAIL")
        self.assertTrue(self.accept(result.receipt, result.obligation))
        self.assertEqual(self.count(result.obligation), 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM fixture_receipts").fetchone()[0], 1)
