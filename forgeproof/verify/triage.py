"""Local, unwitnessed diagnostic triage for the synthetic fixture."""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.history import _initial_state
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.storage.sqlite import StateConflict, _require_foreign_keys, read_record
from .obligations import _identifier, open_fixture_criteria
from .receipts import _verifier_key, count_fixture_receipts


def _state(controller, principal, task):
    evidence = parse_json(controller._authorized_row(principal, task)[0])
    row = controller.connection.execute('SELECT version, record_digest FROM states WHERE entity=?', (task,)).fetchone()
    if row is None:
        raise StateConflict('missing task')
    return row[0], _initial_state(controller, task, parse_json(read_record(controller.connection, row[1])), evidence)


def _verify(document, obligation, store, trust, revoked, excluded):
    open_fixture_criteria([obligation], [])
    if not isinstance(document, SignedDocument) or type(document.signature) is not bytes:
        raise ValueError('invalid diagnostic')
    body = parse_json(canonical_json(document.body))
    if (type(body) is not dict or set(body) != {'id', 'task', 'subject', 'criterion', 'kind', 'definition', 'evidence'} or
            not _identifier(body['id']) or not _identifier(body['criterion']) or body['task'] != obligation.task or
            body['subject'] != obligation.subject_digest or body['definition'] != obligation.definition_digest or
            body['kind'] not in ('contradiction', 'irrelevant', 'new_requirement') or
            (body['kind'] != 'new_requirement' and body['criterion'] != obligation.criterion)):
        raise ValueError('diagnostic identity mismatch')
    key = _verifier_key(document.signer, trust, revoked, excluded)
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(document.signature, signing_bytes('diagnostic', body))
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError('invalid diagnostic signature') from exc
    store.read(body['subject'])
    store.read(body['evidence'])
    return body


def ingest_fixture_diagnostic(controller, principal, document, obligation, *, store, trusted_verifiers, revoked, excluded_keys):
    """Record an independent fixture signer's typed diagnostic, with replay protection."""
    db = controller.connection
    _require_foreign_keys(db)
    db.execute('BEGIN IMMEDIATE')
    try:
        _, state = _state(controller, principal, obligation.task)
        excluded = tuple(excluded_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys)
        body = _verify(document, obligation, store, trusted_verifiers, revoked, excluded)
        if (obligation.contract != f"contract-{state['contract_version']}" or obligation.plan != f"plan-{state['plan_version']}" or
                obligation.criterion not in state['criteria'] or
                (body['kind'] == 'new_requirement' and body['criterion'] in state['criteria'])):
            raise ValueError('stale or invalid diagnostic')
        raw = canonical_json(body)
        fingerprint = hashlib.sha256(raw + b'\0' + document.signer.encode() + b'\0' + document.signature).hexdigest()
        semantic = hashlib.sha256(canonical_json({k: v for k, v in body.items() if k != 'id'})).hexdigest()
        previous = db.execute('SELECT fingerprint, disposition, revision FROM fixture_diagnostics WHERE task=? AND diagnostic_id=?', (obligation.task, body['id'])).fetchone()
        if previous:
            if previous[0] != fingerprint:
                raise StateConflict('diagnostic id reused')
            db.execute('COMMIT')
            return {'disposition': previous[1], 'revision': previous[2], 'credit': 0}
        duplicate = db.execute('SELECT 1 FROM fixture_diagnostics WHERE task=? AND semantic=?', (obligation.task, semantic)).fetchone()
        disposition = ('DUPLICATE_CLOSED' if duplicate else {'contradiction': 'CONTRADICTION_PENDING', 'irrelevant': 'IRRELEVANT_CLOSED', 'new_requirement': 'NEW_REQUIREMENT_PENDING'}[body['kind']])
        row = db.execute('SELECT revision FROM fixture_evidence_state WHERE task=?', (obligation.task,)).fetchone()
        revision = (row[0] if row else 0) + 1
        db.execute('INSERT INTO fixture_evidence_state VALUES (?, ?, ?) ON CONFLICT(task) DO UPDATE SET revision=excluded.revision, triaged_through=excluded.triaged_through', (obligation.task, revision, revision))
        db.execute('INSERT INTO fixture_diagnostics (task, diagnostic_id, fingerprint, semantic, subject, criterion, kind, disposition, revision, body, signer, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (obligation.task, body['id'], fingerprint, semantic, body['subject'], body['criterion'], body['kind'], disposition, revision, raw, document.signer, document.signature))
        db.execute('COMMIT')
        return {'disposition': disposition, 'revision': revision, 'credit': 0}
    except BaseException:
        db.execute('ROLLBACK')
        raise


def assess_fixture_eligibility(controller, principal, obligation, *, trusted_verifiers, revoked, excluded_keys):
    """Return a fixture-only coverage signal, never production delivery authority."""
    db = controller.connection
    _, state = _state(controller, principal, obligation.task)
    open_fixture_criteria([obligation], [])
    if obligation.contract != f"contract-{state['contract_version']}" or obligation.plan != f"plan-{state['plan_version']}" or obligation.criterion not in state['criteria']:
        return 'STALE_PLAN'
    if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND subject=? AND disposition='CONTRADICTION_PENDING'", (obligation.task, obligation.subject_digest)).fetchone():
        return 'HOLD_CONTRADICTION'
    count = count_fixture_receipts(db, obligation, trusted_verifiers=trusted_verifiers, revoked=revoked, excluded_keys=excluded_keys)
    return 'COVERED' if count >= obligation.repetitions else 'OPEN'
