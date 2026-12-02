"""Atomic fixture blob references and idempotent-consumer outbox."""
from forgeproof.core.canonical import canonical_json
from .sqlite import StateConflict, _require_foreign_keys, compare_and_append_in_transaction, put_record


def commit_blob_effect(db, store, entity, expected_version, blob_digest, operation_key, notification_key):
    """Commit a verified blob reference, state event and notification intent together."""
    if any(type(value) is not str or not value for value in (entity, operation_key, notification_key)):
        raise ValueError("invalid effect identity")
    data = store.read(blob_digest)
    _require_foreign_keys(db)
    db.execute("BEGIN IMMEDIATE")
    try:
        # Recheck under the transaction; the fixture store has trusted, controlled writers.
        if store.read(blob_digest) != data:
            raise ValueError("blob changed")
        key = "blob:" + operation_key
        existing = db.execute("SELECT sequence, entity, expected_version FROM events WHERE operation_key=?", (key,)).fetchone()
        if existing:
            ref = db.execute("SELECT blob_digest, length FROM blob_refs WHERE event_sequence=?", (existing[0],)).fetchone()
            notice = db.execute("SELECT notification_key, blob_digest FROM outbox WHERE event_sequence=?", (existing[0],)).fetchone()
            if (existing[1:] != (entity, expected_version) or ref != (blob_digest, len(data)) or
                    notice != (notification_key, blob_digest)):
                raise StateConflict("operation key reused with changed effect")
            db.execute("COMMIT")
            return existing[0]
        record = {"type": "BlobReference", "version": 1,
                  "body": {"entity": entity, "blob": blob_digest, "length": len(data)}}
        digest = put_record(db, canonical_json(record))
        sequence = compare_and_append_in_transaction(db, entity, expected_version, digest, key)
        db.execute("INSERT INTO blob_refs VALUES (?, ?, ?)", (sequence, blob_digest, len(data)))
        db.execute("INSERT INTO outbox(event_sequence, notification_key, blob_digest) VALUES (?, ?, ?)",
                   (sequence, notification_key, blob_digest))
        db.execute("COMMIT")
        return sequence
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def dispatch_pending(db, store, send):
    """Deliver pending fixture notices; receiver must deduplicate notification keys."""
    _require_foreign_keys(db)
    rows = db.execute("SELECT event_sequence, notification_key, blob_digest FROM outbox WHERE delivered=0 ORDER BY event_sequence").fetchall()
    for sequence, key, digest in rows:
        store.read(digest)
        send(key, digest)
        db.execute("UPDATE outbox SET delivered=1 WHERE event_sequence=?", (sequence,))
