"""Versioned local SQLite projection schema."""
import sqlite3

CURRENT_VERSION = 10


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
            if version == 2:
                connection.execute("CREATE TABLE states (entity TEXT PRIMARY KEY, version INTEGER NOT NULL CHECK(version >= 0), record_digest TEXT NOT NULL REFERENCES records(digest))")
                connection.execute("CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, entity TEXT NOT NULL REFERENCES states(entity), expected_version INTEGER NOT NULL, version INTEGER NOT NULL, record_digest TEXT NOT NULL REFERENCES records(digest), operation_key TEXT NOT NULL UNIQUE)")
                connection.execute("PRAGMA user_version = 3")
                version = 3
            if version == 3:
                connection.execute("CREATE TABLE submissions (principal TEXT NOT NULL, intent TEXT NOT NULL, fingerprint TEXT NOT NULL, task_id TEXT NOT NULL REFERENCES states(entity), response BLOB NOT NULL, evidence BLOB NOT NULL, PRIMARY KEY(principal, intent))")
                connection.execute("PRAGMA user_version = 4")
                version = 4
            if version == 4:
                connection.execute("CREATE TABLE blob_refs (event_sequence INTEGER PRIMARY KEY REFERENCES events(sequence), blob_digest TEXT NOT NULL, length INTEGER NOT NULL CHECK(length >= 0))")
                connection.execute("CREATE TABLE outbox (event_sequence INTEGER PRIMARY KEY REFERENCES events(sequence), notification_key TEXT NOT NULL UNIQUE, blob_digest TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0 CHECK(delivered IN (0,1)))")
                connection.execute("PRAGMA user_version = 5")
                version = 5
            if version == 5:
                connection.execute("CREATE TABLE candidates (task TEXT PRIMARY KEY REFERENCES states(entity), candidate TEXT NOT NULL UNIQUE, event_sequence INTEGER NOT NULL UNIQUE REFERENCES blob_refs(event_sequence), patch TEXT NOT NULL, base TEXT NOT NULL, native_response TEXT NOT NULL)")
                connection.execute("PRAGMA user_version = 6")
                version = 6
            if version == 6:
                connection.execute("ALTER TABLE candidates ADD COLUMN status TEXT NOT NULL DEFAULT 'RUNNING' CHECK(status IN ('RUNNING','COMPLETED'))")
                connection.execute("CREATE TABLE fixture_receipts (invocation TEXT PRIMARY KEY, challenge TEXT NOT NULL UNIQUE, task TEXT NOT NULL REFERENCES states(entity), criterion TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, canonical BLOB NOT NULL, signer TEXT NOT NULL, signature BLOB NOT NULL, observation BLOB NOT NULL)")
                connection.execute("PRAGMA user_version = 7")
                version = 7
            if version == 7:
                connection.execute("CREATE TABLE fixture_evidence_state (task TEXT PRIMARY KEY REFERENCES states(entity), revision INTEGER NOT NULL, triaged_through INTEGER NOT NULL)")
                connection.execute("CREATE TABLE fixture_diagnostics (task TEXT NOT NULL REFERENCES states(entity), diagnostic_id TEXT NOT NULL, fingerprint TEXT NOT NULL, semantic TEXT NOT NULL, subject TEXT NOT NULL, criterion TEXT NOT NULL, kind TEXT NOT NULL, disposition TEXT NOT NULL, revision INTEGER NOT NULL, body BLOB NOT NULL, signer TEXT NOT NULL, signature BLOB NOT NULL, approval_fingerprint TEXT, approval_result BLOB, PRIMARY KEY(task, diagnostic_id), UNIQUE(task, revision))")
                connection.execute("CREATE TABLE fixture_plans (task TEXT NOT NULL REFERENCES states(entity), plan_version INTEGER NOT NULL, plan_digest TEXT NOT NULL, body BLOB NOT NULL, signer TEXT NOT NULL, signature BLOB NOT NULL, PRIMARY KEY(task, plan_version))")
                connection.execute("PRAGMA user_version = 8")
                version = 8
            if version == 8:
                connection.execute("CREATE TABLE fixture_packets (task TEXT PRIMARY KEY REFERENCES states(entity), principal TEXT NOT NULL, intent TEXT NOT NULL, fingerprint TEXT NOT NULL, recipient TEXT NOT NULL, manifest_blob TEXT NOT NULL, event_sequence INTEGER NOT NULL UNIQUE REFERENCES events(sequence), UNIQUE(principal, intent))")
                connection.execute("PRAGMA user_version = 9")
                version = 9
            if version == 9:
                connection.execute("CREATE TABLE fixture_withdrawals (task TEXT PRIMARY KEY REFERENCES fixture_packets(task), principal TEXT NOT NULL, reason TEXT NOT NULL)")
                connection.execute("CREATE TABLE fixture_read_grants (grant_id TEXT PRIMARY KEY, task TEXT NOT NULL REFERENCES fixture_packets(task), recipient TEXT NOT NULL, granted_at INTEGER NOT NULL, manifest_blob TEXT NOT NULL)")
                connection.execute("PRAGMA user_version = 10")
                version = 10
            if version != CURRENT_VERSION:
                raise ValueError("unsupported schema version")
            foreign_keys = {(row[3], row[2], row[4]) for row in
                            connection.execute("PRAGMA foreign_key_list(record_refs)")}
            if foreign_keys != {("source", "records", "digest"), ("target", "records", "digest")}:
                raise ValueError("invalid reference schema")
            state_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(states)")}
            event_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(events)")}
            if (state_fks != {("record_digest", "records", "digest")} or
                    event_fks != {("record_digest", "records", "digest"), ("entity", "states", "entity")}):
                raise ValueError("invalid state or event schema")
            unique_key = connection.execute(
                "SELECT 1 FROM pragma_index_list('events') AS i JOIN pragma_index_info(i.name) AS c "
                "WHERE i.\"unique\" = 1 GROUP BY i.name HAVING count(*) = 1 AND max(c.name) = 'operation_key'"
            ).fetchone()
            if unique_key is None:
                raise ValueError("missing operation key constraint")
            submission_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(submissions)")}
            if submission_fks != {("task_id", "states", "entity")}:
                raise ValueError("invalid submission schema")
            for table in ("blob_refs", "outbox"):
                constraints = {(row[3], row[2], row[4]) for row in connection.execute(f"PRAGMA foreign_key_list({table})")}
                if constraints != {("event_sequence", "events", "sequence")}:
                    raise ValueError("invalid blob or outbox schema")
            unique_notice = connection.execute(
                "SELECT 1 FROM pragma_index_list('outbox') AS i JOIN pragma_index_info(i.name) AS c "
                "WHERE i.\"unique\" = 1 GROUP BY i.name HAVING count(*) = 1 AND max(c.name) = 'notification_key'"
            ).fetchone()
            if unique_notice is None:
                raise ValueError("missing notification key constraint")
            candidate_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(candidates)")}
            if candidate_fks != {("task", "states", "entity"), ("event_sequence", "blob_refs", "event_sequence")}:
                raise ValueError("invalid candidate schema")
            receipt_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(fixture_receipts)")}
            if receipt_fks != {("task", "states", "entity")}:
                raise ValueError("invalid receipt schema")
            for field in ("invocation", "challenge", "digest"):
                unique = connection.execute(
                    "SELECT 1 FROM pragma_index_list('fixture_receipts') AS i JOIN pragma_index_info(i.name) AS c "
                    "WHERE i.\"unique\" = 1 GROUP BY i.name HAVING count(*) = 1 AND max(c.name) = ?", (field,)
                ).fetchone()
                if unique is None:
                    raise ValueError("missing receipt uniqueness constraint")
            for table in ("fixture_evidence_state", "fixture_diagnostics", "fixture_plans"):
                constraints = {(row[3], row[2], row[4]) for row in connection.execute(f"PRAGMA foreign_key_list({table})")}
                if constraints != {("task", "states", "entity")}:
                    raise ValueError("invalid fixture evidence schema")
            packet_fks = {(row[3], row[2], row[4]) for row in connection.execute("PRAGMA foreign_key_list(fixture_packets)")}
            if packet_fks != {("task", "states", "entity"), ("event_sequence", "events", "sequence")}:
                raise ValueError("invalid fixture packet schema")
            for table in ("fixture_withdrawals", "fixture_read_grants"):
                constraints = {(row[3], row[2], row[4]) for row in connection.execute(f"PRAGMA foreign_key_list({table})")}
                if constraints != {("task", "fixture_packets", "task")}:
                    raise ValueError("invalid fixture read schema")
            if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("dangling record reference")
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        return connection
    except BaseException:
        connection.close()
        raise


def put_record(connection, raw):
    """Store a validated canonical record and return its identity."""
    from forgeproof.core.records import canonical_record

    canonical, digest = canonical_record(raw)
    connection.execute("INSERT INTO records (digest, canonical) VALUES (?, ?) ON CONFLICT(digest) DO NOTHING", (digest, canonical))
    if read_record(connection, digest) != canonical:
        raise ValueError("record identity conflict")
    return digest


def read_record(connection, digest):
    """Read and revalidate a record, rejecting corrupted identity or bytes."""
    from forgeproof.core.records import canonical_record

    row = connection.execute("SELECT canonical FROM records WHERE digest = ?", (digest,)).fetchone()
    if row is None:
        raise KeyError(digest)
    canonical, actual = canonical_record(row[0])
    if actual != digest or canonical != row[0]:
        raise ValueError("corrupt record")
    return canonical


def add_reference(connection, source, target):
    """Add a reference only when both records exist in this projection."""
    connection.execute("INSERT INTO record_refs (source, target) VALUES (?, ?)", (source, target))


class StateConflict(ValueError):
    """An expected state or operation key did not match."""


def _require_foreign_keys(connection):
    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        raise ValueError("foreign keys disabled")


def initialize_state(connection, entity, record_digest):
    """Initialize a projection entity at version zero."""
    _require_foreign_keys(connection)
    if type(entity) is not str or not entity:
        raise ValueError("invalid entity")
    connection.execute("INSERT INTO states(entity, version, record_digest) VALUES (?, 0, ?)",
                       (entity, record_digest))


def compare_and_append_in_transaction(connection, entity, expected_version, record_digest, operation_key):
    """Apply a CAS inside an already active transaction; caller commits or rolls back."""
    _require_foreign_keys(connection)
    if not connection.in_transaction:
        raise ValueError("active transaction required")
    if (type(entity) is not str or not entity or type(operation_key) is not str or not operation_key or
            type(record_digest) is not str or not record_digest or type(expected_version) is not int or
            expected_version < 0 or expected_version >= 2**53 - 1):
        raise ValueError("invalid transition")
    existing = connection.execute(
        "SELECT sequence, entity, expected_version, record_digest FROM events WHERE operation_key = ?",
        (operation_key,),
    ).fetchone()
    if existing:
        if existing[1:] != (entity, expected_version, record_digest):
            raise StateConflict("operation key reused with changed transition")
        return existing[0]
    updated = connection.execute(
        "UPDATE states SET version = version + 1, record_digest = ? WHERE entity = ? AND version = ?",
        (record_digest, entity, expected_version),
    )
    if updated.rowcount != 1:
        raise StateConflict("stale or missing state")
    event = connection.execute(
        "INSERT INTO events(entity, expected_version, version, record_digest, operation_key) VALUES (?, ?, ?, ?, ?)",
        (entity, expected_version, expected_version + 1, record_digest, operation_key),
    )
    return event.lastrowid


def compare_and_append(connection, entity, expected_version, record_digest, operation_key):
    """Atomically advance one state and append an ordered event, or replay its result."""
    _require_foreign_keys(connection)
    connection.execute("BEGIN IMMEDIATE")
    try:
        sequence = compare_and_append_in_transaction(connection, entity, expected_version, record_digest, operation_key)
        connection.execute("COMMIT")
        return sequence
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
