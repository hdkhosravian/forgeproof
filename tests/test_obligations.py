"""Owner-scoped A2 fixture compilation with verifier-held driver identities."""
import hashlib
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
        self.private = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        self.keys = {name: key.public_key().public_bytes(serialization.Encoding.Raw,
                     serialization.PublicFormat.Raw) for name, key in self.private.items()}
        self.drivers = {"driver-one": b"verifier-held definition one", "driver-two": b"verifier-held definition two"}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor", "zero"]}
        self.policy = self.signed("owner", "policy", policy)
        self.plan = {"task": "task-1", "repository": "fixture", "base": BASE,
                     "contract": "contract-1", "plan": "plan-1", "criteria": [
                         {"id": "zero", "description": "zero case", "driver": "driver-two",
                          "driver_sha256": hashlib.sha256(self.drivers["driver-two"]).hexdigest(), "assurance": "A2"},
                         {"id": "successor", "description": "successor cases", "driver": "driver-one",
                          "driver_sha256": hashlib.sha256(self.drivers["driver-one"]).hexdigest(), "assurance": "A2"}]}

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
