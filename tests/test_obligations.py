"""Owner-scoped A2 fixture compilation with verifier-held driver identities."""
import hashlib
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.build.fixture import BASE, observe_fixture_environment
from forgeproof.build.supervised import capture_fixture_build, start_fixture_build
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.obligations import compile_fixture_plan

ROOT = Path(__file__).resolve().parents[1]


class ObligationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.repo = cls.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main",
                        str(ROOT / "fixtures/reference/base.bundle"), str(cls.repo)], check=True)
        patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        env = observe_fixture_environment()
        cls.store = BlobStore(cls.root / "store")
        session = start_fixture_build(cls.repo, BASE, patch, allowed_paths={"next_integer.py"},
                                      expected_environment=env, output_parent=cls.root)
        try:
            if session.wait() != 0:
                raise RuntimeError("fixture builder failed")
            cls.observation = capture_fixture_build(session, cls.store)
        finally:
            session.close()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        class _Signer:
            def __init__(self, seed):
                self._seed = seed
            def sign(self, data):
                return ed25519_sign(self._seed, data)
        self.private = {name: _Signer(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        self.keys = {name: ed25519_public_key_from_private(bytes([n]) * 32)
                     for n, name in enumerate(("owner", "controller"), 1)}
        self.drivers = {"driver-one": b"verifier-held definition one", "driver-two": b"verifier-held definition two"}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor", "zero"]}
        self.policy = self.signed("owner", "policy", policy)
        self.plan = {"task": "task-1", "repository": "fixture", "base": BASE,
                     "contract": "contract-1", "plan": "plan-1", "criteria": [
                         {"id": "zero", "description": "zero case", "driver": "driver-two",
                          "driver_sha256": hashlib.sha256(self.drivers["driver-two"]).hexdigest(), "assurance": "A2", "repetitions": 1, "freshness": "fresh-invocation"},
                         {"id": "successor", "description": "successor cases", "driver": "driver-one",
                          "driver_sha256": hashlib.sha256(self.drivers["driver-one"]).hexdigest(), "assurance": "A2", "repetitions": 1, "freshness": "fresh-invocation"}]}

    def signed(self, name, purpose, body):
        return SignedDocument(body, name, self.private[name].sign(signing_bytes(purpose, body)))

    def compile(self, plan=None, **changes):
        arguments = dict(expected_task="task-1", expected_repository="fixture", expected_contract="contract-1",
                         expected_plan="plan-1", policy=self.policy, delegation=None, keys=self.keys,
                         owners={"owner"}, controllers={"controller"}, drivers=self.drivers,
                         observation=self.observation, store=self.store)
        arguments.update(changes)
        return compile_fixture_plan(plan or self.signed("owner", "verification_plan", self.plan), **arguments)

    def test_compiles_each_approved_criterion_to_exact_driver_and_subject(self):
        obligations = self.compile()
        self.assertEqual([item.criterion for item in obligations], ["successor", "zero"])
        self.assertNotEqual(obligations[0].definition_digest, obligations[1].definition_digest)
        self.assertEqual(obligations[0].driver_digest, hashlib.sha256(self.drivers["driver-one"]).hexdigest())
        self.assertEqual({item.subject_digest for item in obligations}, {self.observation.sealed_blob})
        self.assertEqual({item.environment_digest for item in obligations}, {self.observation.environment_digest})
        self.assertEqual({(item.assurance, item.repetitions) for item in obligations}, {("A2", 1)})
        self.assertNotIn("verifier-held definition one", repr(obligations))

    def test_unsigned_replaced_or_wrong_plan_is_rejected(self):
        controller_plan = self.signed("controller", "verification_plan", self.plan)
        changed = {**self.plan, "criteria": self.plan["criteria"][:1]}
        signed_changed = self.signed("owner", "verification_plan", changed)
        original = self.signed("owner", "verification_plan", self.plan)
        forged = SignedDocument(changed, "owner", original.signature)
        for document in (controller_plan, signed_changed, forged):
            with self.subTest(signer=document.signer), self.assertRaises(ValueError):
                self.compile(document)
        with self.assertRaises(ValueError):
            self.compile(expected_task="another-task")
        with self.assertRaises(ValueError):
            self.compile(expected_repository="another-repository")

    def test_wrong_driver_assurance_or_subject_is_rejected(self):
        with self.assertRaises(ValueError):
            self.compile(drivers={**self.drivers, "driver-one": b"changed"})
        lower = {**self.plan, "criteria": [{**row, "assurance": "A1"} for row in self.plan["criteria"]]}
        with self.assertRaises(ValueError):
            self.compile(self.signed("owner", "verification_plan", lower))
        with self.assertRaises(ValueError):
            self.compile(observation=replace(self.observation, artifact_sha256="0" * 64))
        with self.assertRaises(ValueError):
            self.compile(observation=replace(self.observation, environment_digest="0" * 64))

    def claim(self, obligation, **overrides):
        from forgeproof.verify.obligations import FixtureClaim
        values = {name: getattr(obligation, name) for name in
                  ("task", "contract", "plan", "plan_digest", "criterion", "definition_digest",
                   "driver_digest", "subject_digest", "environment_digest", "assurance", "freshness")}
        return FixtureClaim(**{**values, "outcome": "PASS", "invocation": "invocation-1", **overrides})

    def test_unrelated_or_lower_assurance_claim_leaves_criterion_open(self):
        from forgeproof.verify.obligations import open_fixture_criteria
        obligations = self.compile()
        successor, zero = obligations
        base = self.claim(successor)
        variants = [self.claim(successor, criterion="unrelated"), self.claim(successor, assurance="A1"),
                    self.claim(successor, definition_digest="0" * 64), self.claim(successor, driver_digest="0" * 64),
                    self.claim(successor, subject_digest="0" * 64), self.claim(successor, environment_digest="0" * 64),
                    self.claim(successor, plan_digest="0" * 64), self.claim(successor, task="other"),
                    self.claim(successor, outcome="FAIL"), self.claim(successor, freshness="stale"),
                    self.claim(successor, criterion=zero.criterion)]
        for claim in variants:
            with self.subTest(claim=claim):
                self.assertEqual(open_fixture_criteria(obligations, [claim]), ("successor", "zero"))
        self.assertEqual(open_fixture_criteria(obligations, [replace(base, assurance=[])]), ("successor", "zero"))
        self.assertEqual(open_fixture_criteria(obligations, [base]), ("zero",))
        self.assertEqual(open_fixture_criteria(obligations, [base, self.claim(zero, invocation="invocation-2")]), ())

    def test_duplicate_and_conflicting_invocations_do_not_add_credit(self):
        from forgeproof.verify.obligations import open_fixture_criteria
        obligation = replace(self.compile()[0], repetitions=2)
        claim = self.claim(obligation)
        self.assertEqual(open_fixture_criteria([obligation], [claim, claim]), ("successor",))
        self.assertEqual(open_fixture_criteria([obligation], [claim, replace(claim, invocation="invocation-2")]), ())
        conflicting = replace(claim, outcome="FAIL")
        self.assertEqual(open_fixture_criteria([obligation], [claim, conflicting, replace(claim, invocation="invocation-2")]), ("successor",))

    def test_signed_run_count_and_freshness_are_retained(self):
        rows = [{**row, "repetitions": 2} for row in self.plan["criteria"]]
        plan = {**self.plan, "criteria": rows}
        obligations = self.compile(self.signed("owner", "verification_plan", plan))
        self.assertEqual({(item.repetitions, item.freshness) for item in obligations}, {(2, "fresh-invocation")})
        for field, value in (("repetitions", 0), ("freshness", "unbounded")):
            invalid = {**self.plan, "criteria": [{**row, field: value} for row in self.plan["criteria"]]}
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.compile(self.signed("owner", "verification_plan", invalid))
