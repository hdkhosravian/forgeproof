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
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 10)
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

    def test_record_identity_survives_upgrade_and_corruption_is_detected(self):
        from forgeproof.core.records import canonical_record
        from forgeproof.storage.sqlite import add_reference, put_record, read_record

        raw = b'{"version":1,"type":"SnapshotManifest","body":{"tree":"c","patch":"b","materials":[],"base":"a"}}'
        canonical, expected = canonical_record(raw)
        with tempfile.TemporaryDirectory() as temp:
            fresh = Path(temp) / "fresh"
            legacy = Path(temp) / "legacy"
            with sqlite3.connect(legacy) as db:
                db.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                db.execute("CREATE TABLE record_refs (source TEXT NOT NULL REFERENCES records(digest), target TEXT NOT NULL REFERENCES records(digest), PRIMARY KEY(source, target))")
                db.execute("INSERT INTO records VALUES (?, ?)", (expected, canonical))
                db.execute("PRAGMA user_version = 1")
            clean = open_store(fresh)
            upgraded = open_store(legacy)
            try:
                self.assertEqual(put_record(clean, raw), expected)
                self.assertEqual(read_record(clean, expected), read_record(upgraded, expected))
                add_reference(clean, expected, expected)
                with self.assertRaises(sqlite3.IntegrityError):
                    add_reference(clean, expected, "missing")
                self.assertEqual(clean.execute("SELECT COUNT(*) FROM record_refs").fetchone()[0], 1)
                clean.execute("UPDATE records SET canonical = ? WHERE digest = ?", (b"{}", expected))
                with self.assertRaises(ValueError):
                    read_record(clean, expected)
            finally:
                clean.close()
                upgraded.close()

    def test_failed_upgrade_rolls_back_schema_version(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "legacy"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                db.execute("CREATE TABLE record_refs (source TEXT, target TEXT)")
                db.execute("CREATE TABLE projection_meta (key TEXT)")
                db.execute("PRAGMA user_version = 1")
            with self.assertRaises(sqlite3.OperationalError):
                open_store(path)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_claimed_version_without_foreign_keys_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                db.execute("CREATE TABLE record_refs (source TEXT, target TEXT)")
                db.execute("CREATE TABLE projection_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("PRAGMA user_version = 2")
            with self.assertRaises(ValueError):
                open_store(path)
