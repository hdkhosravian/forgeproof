"""Synthetic receipt signing over actual fixture driver invocations."""
import hashlib
import unittest
from dataclasses import replace
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
        self.private = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
        public = self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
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
