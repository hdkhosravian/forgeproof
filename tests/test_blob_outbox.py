"""Atomic blob reference and fixture outbox behavior."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.outbox import commit_blob_effect, dispatch_pending
from forgeproof.storage.sqlite import StateConflict, initialize_state, open_store, put_record


class BlobOutboxTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = open_store(self.root / "state.db")
        self.store = BlobStore(self.root / "store")
        raw = b'{"type":"SnapshotManifest","version":1,"body":{"base":"a","patch":"b","tree":"c","materials":[]}}'
        self.initial = put_record(self.db, raw)
        initialize_state(self.db, "task", self.initial)
        self.digest = self.store.seal(self.store.stage(b"payload"))

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_commit_and_duplicate_conflicts_are_atomic(self):
        seq = commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "notice")
        self.assertEqual(commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "notice"), seq)
        with self.assertRaises(StateConflict):
            commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "changed")
        with self.assertRaises(sqlite3.IntegrityError):
            commit_blob_effect(self.db, self.store, "task", 1, self.digest, "other", "notice")
        self.assertEqual(self.db.execute("SELECT version FROM states WHERE entity='task'").fetchone()[0], 1)
        for table in ("events", "blob_refs", "outbox"):
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 1)

    def test_missing_blob_creates_no_effect(self):
        missing = hashlib.sha256(b"missing").hexdigest()
        with self.assertRaises(FileNotFoundError):
            commit_blob_effect(self.db, self.store, "task", 0, missing, "op", "notice")
        self.assertEqual(self.db.execute("SELECT version, record_digest FROM states WHERE entity='task'").fetchone(), (0, self.initial))
        for table in ("events", "blob_refs", "outbox"):
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_lost_notification_ack_replays_to_idempotent_receiver(self):
        commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "notice")
        received = {}
        attempts = []
        def receiver(key, digest):
            attempts.append(key)
            received.setdefault(key, digest)
            if len(attempts) == 1:
                raise TimeoutError("ack lost after receiver accepted")
        with self.assertRaises(TimeoutError):
            dispatch_pending(self.db, self.store, receiver)
        self.assertEqual(self.db.execute("SELECT delivered FROM outbox").fetchone()[0], 0)
        dispatch_pending(self.db, self.store, receiver)
        dispatch_pending(self.db, self.store, receiver)
        self.assertEqual(attempts, ["notice", "notice"])
        self.assertEqual(received, {"notice": self.digest})
        self.assertEqual(self.db.execute("SELECT delivered FROM outbox").fetchone()[0], 1)
