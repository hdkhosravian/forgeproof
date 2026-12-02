"""Synthetic candidate with independently granted reference base."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.attempt import BASE, FakeAttempt
from forgeproof.controller.submit import SubmitController
from forgeproof.gateway.fake import FakeGateway
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.sqlite import open_store

ROOT = Path(__file__).resolve().parents[1]


class FakeAttemptTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = open_store(root / "state.db")
        self.store = BlobStore(root / "blobs")
        self.gateway = FakeGateway()
        self.proposal = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        self.attempt = FakeAttempt(self.store, self.gateway, self.proposal)
        self.private = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: key.public_key().public_bytes(serialization.Encoding.Raw,
                serialization.PublicFormat.Raw) for name, key in self.private.items()}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}
        signed = self.sign("owner", "policy", policy)
        grant = {"repository": "fixture", "base": BASE, "ref": "refs/heads/main", "target": "linux-x86_64",
                 "read_scope": ["next_integer.py"], "write_scope": ["next_integer.py"]}
        self.grant = self.sign("owner", "fixture_grant", grant)
        self.service = SubmitController(self.db, repositories={"alice": {"fixture"}}, policy=signed,
                                        delegation=None, keys=keys, owners={"owner"}, controllers={"controller"},
                                        controller="controller", sign=self.private["controller"].sign,
                                        release="r1", fixture_grant=self.grant)
        self.request = {"repository": "fixture", "text": "fix it", "scope": ["next_integer.py"],
                        "criteria": ["successor"], "route": "fake"}

    def sign(self, name, purpose, body):
        return SignedDocument(body, name, self.private[name].sign(signing_bytes(purpose, body)))

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_candidate_exact_blob_and_idempotent_creation(self):
        task = self.service.submit("alice", "submit", self.request)["task"]
        candidate = self.attempt.create(self.service, "alice", task)
        self.assertEqual(candidate["patch"], hashlib.sha256(self.proposal).hexdigest())
        self.assertEqual(self.store.read(candidate["patch"]), self.proposal)
        self.assertEqual(self.attempt.create(self.service, "alice", task), candidate)
        self.assertEqual(self.gateway.dispatch_count, 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM blob_refs").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        self.service.steer("alice", task, "steer", 1, "inspect")
        self.assertEqual(self.service.status("alice", task)["record"]["body"]["candidate"], candidate)

    def test_missing_or_wrong_owner_grant_denies_without_attempt(self):
        self.service.fixture_grant = None
        task = self.service.submit("alice", "submit", self.request)["task"]
        with self.assertRaises(ValueError):
            self.attempt.create(self.service, "alice", task)
        self.assertEqual(self.gateway.dispatch_count, 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 0)
        self.service.fixture_grant = self.sign("controller", "fixture_grant", self.grant.body)
        with self.assertRaises(ValueError):
            self.service.submit("alice", "other", self.request)
        self.assertEqual(self.gateway.dispatch_count, 0)
