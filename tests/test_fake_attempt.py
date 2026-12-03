"""Synthetic candidate with independently granted reference base."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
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
        class _Signer:
            def __init__(self, seed):
                self._seed = seed
            def sign(self, data):
                return ed25519_sign(self._seed, data)
        self.private = {name: _Signer(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: ed25519_public_key_from_private(bytes([n]) * 32)
                for n, name in enumerate(("owner", "controller"), 1)}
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

    def test_normal_submit_produces_one_candidate_and_replays(self):
        self.service.attempt = self.attempt
        result = self.service.submit("alice", "submit", self.request)
        self.assertEqual(result["candidate"]["patch"], hashlib.sha256(self.proposal).hexdigest())
        self.assertEqual(self.store.read(result["candidate"]["patch"]), self.proposal)
        self.assertEqual(self.service.submit("alice", "submit", self.request), result)
        self.assertEqual(self.gateway.dispatch_count, 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_unsupported_mode_is_denied_before_submission_and_attempt(self):
        self.service.attempt = self.attempt
        with self.assertRaises(ValueError):
            self.service.submit("alice", "submit", self.request, mode="high")
        self.assertEqual(self.gateway.dispatch_count, 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 0)

    def test_retry_after_post_submit_failure_completes_original_task(self):
        class Interrupted:
            def create(self, controller, principal, task):
                raise RuntimeError("simulated interruption after submit")
        self.service.attempt = Interrupted()
        with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
            self.service.submit("alice", "submit", self.request)
        row = self.db.execute("SELECT task_id FROM submissions").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 0)
        self.service.attempt = self.attempt
        result = self.service.submit("alice", "submit", self.request)
        self.assertEqual(result["task"], row[0])
        self.assertEqual(self.gateway.dispatch_count, 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)

    def test_corrupt_candidate_is_not_returned_on_retry(self):
        import os
        from forgeproof.storage.blobs import BlobIntegrityError

        self.service.attempt = self.attempt
        result = self.service.submit("alice", "submit", self.request)
        blob = self.store.blobs / result["candidate"]["patch"]
        os.chmod(blob, 0o600)
        blob.write_bytes(b"corrupt")
        with self.assertRaises(BlobIntegrityError):
            self.service.submit("alice", "submit", self.request)
        self.assertEqual(self.gateway.dispatch_count, 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)

    def test_concurrent_duplicate_submit_creates_one_candidate(self):
        import concurrent.futures
        import threading

        path = Path(self.temp.name) / "state.db"
        barrier = threading.Barrier(2, timeout=5)
        def submit():
            db = open_store(path)
            try:
                service = SubmitController(db, repositories=self.service.repositories, policy=self.service.policy,
                                           delegation=None, keys=self.service.keys, owners=self.service.owners,
                                           controllers=self.service.controllers, controller="controller",
                                           sign=self.private["controller"].sign, release="r1",
                                           fixture_grant=self.grant, attempt=self.attempt)
                barrier.wait()
                return service.submit("alice", "same", self.request)
            finally:
                db.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = [future.result(timeout=10) for future in [pool.submit(submit), pool.submit(submit)]]
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.gateway.dispatch_count, 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)
