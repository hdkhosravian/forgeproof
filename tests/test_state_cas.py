"""Atomic projection transitions and operation-key replay."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgeproof.storage.sqlite import StateConflict, compare_and_append, initialize_state, open_store, put_record


def record(value):
    return ('{"type":"SnapshotManifest","version":1,"body":{"base":"a","patch":"b","tree":"' + value + '","materials":[]}}').encode()


class StateCasTest(unittest.TestCase):
    def test_replay_conflict_and_atomic_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            db = open_store(Path(temp) / "state.db")
            try:
                before = put_record(db, record("before"))
                after = put_record(db, record("after"))
                initialize_state(db, "task", before)
                seq = compare_and_append(db, "task", 0, after, "key")
                self.assertEqual(compare_and_append(db, "task", 0, after, "key"), seq)
                with self.assertRaises(StateConflict):
                    compare_and_append(db, "task", 0, before, "key")
                with self.assertRaises(StateConflict):
                    compare_and_append(db, "task", 0, after, "other")
                with self.assertRaises(sqlite3.IntegrityError):
                    compare_and_append(db, "task", 1, "missing", "new")
                self.assertEqual(db.execute("SELECT version, record_digest FROM states WHERE entity='task'").fetchone(), (1, after))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
            finally:
                db.close()
