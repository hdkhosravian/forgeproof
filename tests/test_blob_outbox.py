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

    def test_kill_after_seal_and_after_commit_before_response(self):
        import select
        import subprocess
        import sys

        program = r'''
import sys
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.outbox import commit_blob_effect
from forgeproof.storage.sqlite import open_store
store = BlobStore(sys.argv[1])
item = store.stage(b"crash-blob")
digest = store.seal(item)
if sys.argv[3] == "after":
    db = open_store(sys.argv[2])
    sequence = commit_blob_effect(db, store, "task", 0, digest, "crash-op", "crash-notice")
    db.close()
else:
    sequence = 0
print(f"{digest} {sequence}", flush=True)
sys.stdin.read(1)
'''
        expected = hashlib.sha256(b"crash-blob").hexdigest()
        for point in ("before", "after"):
            with self.subTest(point=point):
                base = self.root / point
                base.mkdir()
                path = base / "state.db"
                store_path = base / "store"
                store = BlobStore(store_path)
                db = open_store(path)
                raw = b'{"type":"SnapshotManifest","version":1,"body":{"base":"a","patch":"b","tree":"c","materials":[]}}'
                initial = put_record(db, raw)
                initialize_state(db, "task", initial)
                db.close()
                process = subprocess.Popen([sys.executable, "-u", "-c", program, str(store_path), str(path), point],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True)
                try:
                    ready, _, _ = select.select([process.stdout], [], [], 10)
                    self.assertTrue(ready, "child did not reach barrier")
                    parts = process.stdout.readline().strip().split()
                    self.assertEqual(parts[0], expected)
                    sequence = int(parts[1])
                    process.kill()
                    self.assertEqual(process.wait(timeout=10), -9)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
                    process.stdin.close()
                    process.stdout.close()
                    process.stderr.close()
                db = open_store(path)
                try:
                    self.assertEqual(store.read(expected), b"crash-blob")
                    count = 0 if point == "before" else 1
                    for table in ("events", "blob_refs", "outbox"):
                        self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], count)
                    self.assertEqual(db.execute("SELECT version FROM states WHERE entity='task'").fetchone()[0], count)
                    replay = commit_blob_effect(db, store, "task", 0, expected, "crash-op", "crash-notice")
                    if point == "after":
                        self.assertEqual(replay, sequence)
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM blob_refs").fetchone()[0], 1)
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 1)
                finally:
                    db.close()

    def test_corrupt_blob_blocks_commit_and_later_notification(self):
        import os
        from forgeproof.storage.blobs import BlobIntegrityError

        path = self.store.blobs / self.digest
        os.chmod(path, 0o600)
        path.write_bytes(b"corrupt")
        with self.assertRaises(BlobIntegrityError):
            commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "notice")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)

    def test_corruption_after_commit_prevents_fake_notification(self):
        import os
        from forgeproof.storage.blobs import BlobIntegrityError

        commit_blob_effect(self.db, self.store, "task", 0, self.digest, "op", "notice")
        path = self.store.blobs / self.digest
        os.chmod(path, 0o600)
        path.write_bytes(b"corrupt")
        calls = []
        with self.assertRaises(BlobIntegrityError):
            dispatch_pending(self.db, self.store, lambda *args: calls.append(args))
        self.assertEqual(calls, [])
        self.assertEqual(self.db.execute("SELECT delivered FROM outbox").fetchone()[0], 0)
