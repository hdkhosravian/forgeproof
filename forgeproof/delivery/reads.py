"""Locally scoped fixture packet reads; not a witnessed production mailbox."""
import hashlib
import math
import uuid

from forgeproof.core.canonical import parse_json
from forgeproof.core.records import canonical_record
from forgeproof.storage.sqlite import _require_foreign_keys


def withdraw_fixture_packet(controller, principal, task, *, reason):
    """Record an owner-authorized fixture withdrawal before future read grants."""
    if type(reason) is not str or not reason:
        raise ValueError('withdrawal reason required')
    db = controller.connection
    _require_foreign_keys(db)
    db.execute('BEGIN IMMEDIATE')
    try:
        controller._authorized_row(principal, task)
        if db.execute('SELECT 1 FROM fixture_packets WHERE task=?', (task,)).fetchone() is None:
            raise LookupError('packet unavailable')
        previous = db.execute('SELECT principal, reason FROM fixture_withdrawals WHERE task=?', (task,)).fetchone()
        if previous is not None and previous != (principal, reason):
            raise ValueError('withdrawal already recorded')
        if previous is None:
            db.execute('INSERT INTO fixture_withdrawals VALUES (?, ?, ?)', (task, principal, reason))
        db.execute('COMMIT')
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


def read_fixture_packet(db, store, task, recipient, *, authorize, clock, max_total=None, revoked=()):
    """Grant and return all fixture bytes to the current scoped recipient.

    ``authorize`` is a trusted fixture identity/ACL callback, not packet data.
    A read already returned cannot be retracted by a later withdrawal.
    Every read re-checks the live evidence frontier and, when ``revoked`` is supplied, the packet's
    current signer revocations, so evidence or trust changes recorded after publication stop new grants.
    """
    if type(task) is not str or not task or type(recipient) is not str or not recipient or not callable(authorize):
        raise ValueError('invalid fixture reader')
    _require_foreign_keys(db)
    db.execute('BEGIN IMMEDIATE')
    try:
        row = db.execute('SELECT recipient, manifest_blob FROM fixture_packets WHERE task=?', (task,)).fetchone()
        if (row is None or row[0] != recipient or authorize(recipient, task) is not True or
                db.execute('SELECT 1 FROM fixture_withdrawals WHERE task=?', (task,)).fetchone()):
            raise LookupError('packet unavailable')
        raw = store.read(row[1])
        canonical, _ = canonical_record(raw)
        manifest = parse_json(canonical)
        body = manifest['body']
        validity = body['validity']
        now = clock()
        if (canonical != raw or manifest['type'] != 'DeliveryManifest' or body['task'] != task or body['recipient'] != recipient or
                type(now) not in (int, float) or not math.isfinite(now) or type(validity.get('access_until')) is not int or
                now < 0 or now >= validity['access_until']):
            raise LookupError('packet unavailable')
        if (db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND ((subject=? AND disposition='CONTRADICTION_PENDING')"
                       " OR disposition='NEW_REQUIREMENT_PENDING')", (task, body['subject'])).fetchone() or
                validity.get('build_signer') in revoked or
                any(signer in revoked for (signer,) in db.execute(
                    'SELECT signer FROM fixture_receipts WHERE task=? AND digest IN (%s)' % ','.join('?' * len(body['receipts'])),
                    (task, *body['receipts'])))):
            raise LookupError('packet unavailable')
        base = store.read(validity['base_bundle_blob'])
        patch = store.read(validity['patch_blob'])
        build = store.read(validity['build_blob'])
        subject = store.read(body['subject'])
        if (hashlib.sha256(base).hexdigest() != 'f6ab5bbe3b47059501cdbf3d5c0460ef0e14f7e2109b6602b957b220e26550cd' or
                hashlib.sha256(patch).hexdigest() != body['patch'] or
                canonical_record(build)[1] != body['build'] or hashlib.sha256(subject).hexdigest() != body['subject']):
            raise ValueError('fixture bundle integrity failure')
        if max_total is not None and (type(max_total) is not int or max_total < 0 or sum(map(len, (raw, base, patch, build, subject))) > max_total):
            raise ValueError('fixture packet exceeds transport limit')
        db.execute('INSERT INTO fixture_read_grants VALUES (?, ?, ?, ?, ?)',
                   (uuid.uuid4().hex, task, recipient, int(now), row[1]))
        db.execute('COMMIT')
        return {'manifest': raw, 'base_bundle': base, 'patch': patch, 'build_record': build, 'subject': subject}
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise
