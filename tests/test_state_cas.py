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

    def test_two_writers_race_one_version(self):
        import concurrent.futures
        import threading

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.db"
            db = open_store(path)
            before = put_record(db, record("before"))
            left = put_record(db, record("left"))
            right = put_record(db, record("right"))
            initialize_state(db, "task", before)
            db.close()
            barrier = threading.Barrier(2, timeout=5)

            def writer(digest, key):
                connection = open_store(path)
                try:
                    barrier.wait()
                    try:
                        return ("committed", compare_and_append(connection, "task", 0, digest, key), digest)
                    except StateConflict:
                        return ("conflict", None, digest)
                finally:
                    connection.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(writer, left, "left"), pool.submit(writer, right, "right")]
                outcomes = [future.result(timeout=10) for future in futures]
            self.assertEqual(sorted(row[0] for row in outcomes), ["committed", "conflict"])
            winner = next(row for row in outcomes if row[0] == "committed")
            db = open_store(path)
            try:
                self.assertEqual(db.execute("SELECT version, record_digest FROM states WHERE entity='task'").fetchone(), (1, winner[2]))
                self.assertEqual(db.execute("SELECT sequence, record_digest FROM events").fetchall(), [(winner[1], winner[2])])
            finally:
                db.close()

    def test_concurrent_duplicate_returns_one_sequence(self):
        import concurrent.futures
        import threading

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.db"
            db = open_store(path)
            before = put_record(db, record("before"))
            after = put_record(db, record("after"))
            initialize_state(db, "task", before)
            db.close()
            barrier = threading.Barrier(2, timeout=5)
            def writer():
                connection = open_store(path)
                try:
                    barrier.wait()
                    return compare_and_append(connection, "task", 0, after, "same")
                finally:
                    connection.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(writer) for _ in range(2)]
                sequences = [future.result(timeout=10) for future in futures]
            self.assertEqual(sequences[0], sequences[1])
            db = open_store(path)
            try:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT version FROM states WHERE entity='task'").fetchone()[0], 1)
                db.execute("PRAGMA foreign_keys = OFF")
                with self.assertRaises(ValueError):
                    compare_and_append(db, "task", 1, after, "next")
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
            finally:
                db.close()
