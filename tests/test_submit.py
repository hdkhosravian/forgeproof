"""Offline submission and request-to-repository binding."""
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.submit import SubmitController
from forgeproof.storage.sqlite import StateConflict, open_store


class SubmitTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = open_store(Path(self.temp.name) / "projection.db")
        self.private = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: key.public_key().public_bytes(serialization.Encoding.Raw,
                serialization.PublicFormat.Raw) for name, key in self.private.items()}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}
        signed = SignedDocument(policy, "owner", self.private["owner"].sign(signing_bytes("policy", policy)))
        self.service = SubmitController(self.db, repositories={"alice": {"fixture"}}, policy=signed,
                                        delegation=None, keys=keys, owners={"owner"}, controllers={"controller"},
                                        controller="controller", sign=self.private["controller"].sign, release="r1")
        self.request = {"repository": "fixture", "text": "fix it", "scope": ["next_integer.py"],
                        "criteria": ["successor"], "route": "fake"}

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_lost_ack_changed_payload_and_distinct_intent(self):
        first = self.service.submit("alice", "intent-1", self.request)
        retry = self.service.submit("alice", "intent-1", self.request)
        self.assertEqual(first, retry)
        with self.assertRaises(StateConflict):
            self.service.submit("alice", "intent-1", {**self.request, "text": "different"})
        second = self.service.submit("alice", "intent-2", self.request)
        self.assertNotEqual(first["task"], second["task"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM states").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_denials_leave_no_rows(self):
        bad = (("mallory", self.request), ("alice", {**self.request, "repository": "other"}),
               ("alice", {**self.request, "route": "live"}),
               ("alice", {**self.request, "criteria": ["replacement"]}),
               ("alice", {**self.request, "scope": ["private.py"]}))
        for principal, request in bad:
            with self.subTest(principal=principal, request=request), self.assertRaises(ValueError):
                self.service.submit(principal, "x", request)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
