"""Schema migration and fail-closed opening of local projections."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgeproof.storage.sqlite import open_store


class SchemaTest(unittest.TestCase):
    def test_create_and_upgrade(self):
        with tempfile.TemporaryDirectory() as temp:
            fresh = Path(temp) / "fresh.db"
            legacy = Path(temp) / "legacy.db"
            with sqlite3.connect(legacy) as db:
                db.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                db.execute("CREATE TABLE record_refs (source TEXT NOT NULL REFERENCES records(digest), target TEXT NOT NULL REFERENCES records(digest), PRIMARY KEY(source, target))")
                db.execute("INSERT INTO records VALUES (?, ?)", ("original", b"bytes"))
                db.execute("PRAGMA user_version = 1")
            for path in (fresh, legacy):
                db = open_store(path)
                try:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
                    self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute("INSERT INTO record_refs VALUES (?, ?)", ("missing", "also-missing"))
                    if path == legacy:
                        self.assertEqual(db.execute("SELECT canonical FROM records WHERE digest='original'").fetchone(), (b"bytes",))
                finally:
                    db.close()

    def test_unknown_or_unversioned_nonempty_database_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            for version in (0, 999):
                path = Path(temp) / str(version)
                with sqlite3.connect(path) as db:
                    db.execute("CREATE TABLE unrelated (value TEXT)")
                    db.execute(f"PRAGMA user_version = {version}")
                with self.assertRaises(ValueError):
                    open_store(path)
                with sqlite3.connect(path) as db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], version)
                    self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE name='unrelated'").fetchone(), ("unrelated",))
