"""Versioned local SQLite projection schema."""
import sqlite3

CURRENT_VERSION = 2


def open_store(path):
    """Open or migrate a projection, enforcing foreign keys on this connection."""
    connection = sqlite3.connect(path, isolation_level=None)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError("foreign keys unavailable")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("BEGIN IMMEDIATE")
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                existing = connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()
                if existing:
                    raise ValueError("unversioned nonempty database")
                connection.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                connection.execute("CREATE TABLE record_refs (source TEXT NOT NULL REFERENCES records(digest), "
                                   "target TEXT NOT NULL REFERENCES records(digest), PRIMARY KEY(source, target))")
                connection.execute("PRAGMA user_version = 1")
                version = 1
            if version == 1:
                connection.execute("CREATE TABLE projection_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                connection.execute("PRAGMA user_version = 2")
                version = 2
            if version != CURRENT_VERSION:
                raise ValueError("unsupported schema version")
            if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("dangling record reference")
            connection.execute("COMMIT")
        except BaseException:
            connection.execute("ROLLBACK")
            raise
        return connection
    except BaseException:
        connection.close()
        raise
