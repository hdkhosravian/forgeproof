"""Local, unwitnessed diagnostic triage for the synthetic fixture."""
import hashlib

from forgeproof.authority.crypto import ed25519_verify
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
        ed25519_verify(key, document.signature, signing_bytes('diagnostic', body))
    except (TypeError, ValueError) as exc:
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
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise


def assess_fixture_eligibility(controller, principal, obligation, *, trusted_verifiers, revoked, excluded_keys):
    """Return a fixture-only coverage signal, never production delivery authority."""
    db = controller.connection
    _, state = _state(controller, principal, obligation.task)
    open_fixture_criteria([obligation], [])
    if obligation.contract != f"contract-{state['contract_version']}" or obligation.plan != f"plan-{state['plan_version']}" or obligation.criterion not in state['criteria']:
        return 'STALE_PLAN'
    frontier = db.execute("SELECT revision, triaged_through FROM fixture_evidence_state WHERE task=?", (obligation.task,)).fetchone()
    if frontier is not None and frontier[0] != frontier[1]:
        return 'HOLD_EVIDENCE_FRONTIER'
    if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND subject=? AND disposition='CONTRADICTION_PENDING'", (obligation.task, obligation.subject_digest)).fetchone():
        return 'HOLD_CONTRADICTION'
    if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND disposition='NEW_REQUIREMENT_PENDING'", (obligation.task,)).fetchone():
        return 'HOLD_EVIDENCE_FRONTIER'
    excluded = tuple(excluded_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys)
    count = count_fixture_receipts(db, obligation, trusted_verifiers=trusted_verifiers, revoked=revoked, excluded_keys=excluded)
    return 'COVERED' if count >= obligation.repetitions else 'OPEN'


def approve_fixture_requirement(controller, principal, intent, expected_version, diagnostic_id,
                                amendment, plan, obligation, *, observation, store, drivers,
                                trusted_verifiers, revoked, excluded_keys):
    """Atomically approve a diagnostic's additive criterion and its signed fixture plan."""
    from forgeproof.controller.history import amend
    from .obligations import compile_fixture_plan

    if (not _identifier(diagnostic_id) or type(expected_version) is not int or expected_version < 0 or
            not isinstance(amendment, SignedDocument) or not isinstance(plan, SignedDocument)):
        raise ValueError('invalid approval')
    if type(amendment.signature) is not bytes or type(plan.signature) is not bytes:
        raise ValueError('invalid approval signatures')
    amendment = SignedDocument(parse_json(canonical_json(amendment.body)), amendment.signer, amendment.signature)
    plan = SignedDocument(parse_json(canonical_json(plan.body)), plan.signer, plan.signature)
    fingerprint = hashlib.sha256(canonical_json({'principal': principal, 'intent': intent, 'version': expected_version,
        'amendment': amendment.body, 'amendment_signer': amendment.signer, 'amendment_signature': amendment.signature.hex(),
        'plan': plan.body, 'plan_signer': plan.signer, 'plan_signature': plan.signature.hex()})).hexdigest()
    db = controller.connection
    _require_foreign_keys(db)
    db.execute('BEGIN IMMEDIATE')
    try:
        version, state = _state(controller, principal, obligation.task)
        row = db.execute('SELECT disposition, body, signer, signature, approval_fingerprint, approval_result FROM fixture_diagnostics WHERE task=? AND diagnostic_id=?', (obligation.task, diagnostic_id)).fetchone()
        if row is None:
            raise ValueError('unknown diagnostic')
        excluded = tuple(excluded_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys)
        diagnostic = SignedDocument(parse_json(row[1]), row[2], row[3])
        body = _verify(diagnostic, obligation, store, trusted_verifiers, revoked, excluded)
        if row[0] == 'NEW_REQUIREMENT_APPROVED':
            if row[4] != fingerprint:
                raise StateConflict('approval replay changed')
            db.execute('COMMIT')
            return parse_json(row[5])
        if (row[0] != 'NEW_REQUIREMENT_PENDING' or body['kind'] != 'new_requirement' or
                version != expected_version or obligation.contract != f"contract-{state['contract_version']}" or
                obligation.plan != f"plan-{state['plan_version']}"):
            raise StateConflict('diagnostic or task is stale')
        changes = amendment.body.get('changes') if type(amendment.body) is dict else None
        criteria = changes.get('criteria') if type(changes) is dict and set(changes) == {'criteria'} else None
        if (type(criteria) is not list or set(criteria) != set(state['criteria']) | {body['criterion']} or
                len(criteria) != len(state['criteria']) + 1):
            raise ValueError('amendment must add precisely the proposed criterion')
        obligations = compile_fixture_plan(plan, expected_task=obligation.task,
            expected_repository=state['submission']['repository'],
            expected_contract=f"contract-{state['contract_version'] + 1}", expected_plan=f"plan-{state['plan_version'] + 1}",
            policy=controller.policy, delegation=controller.delegation, keys=controller.keys,
            owners=controller.owners, controllers=controller.controllers, drivers=drivers,
            observation=observation, store=store, approved_amendment=amendment)
        if any(item.subject_digest != obligation.subject_digest for item in obligations):
            raise ValueError('plan subject changed')
        result = amend(controller, principal, obligation.task, intent, expected_version, amendment, _in_transaction=True)
        db.execute('INSERT INTO fixture_plans VALUES (?, ?, ?, ?, ?, ?)', (obligation.task, result['plan_version'], obligations[0].plan_digest, canonical_json(plan.body), plan.signer, plan.signature))
        result = {**result, 'disposition': 'NEW_REQUIREMENT_APPROVED', 'plan_digest': obligations[0].plan_digest}
        db.execute('UPDATE fixture_diagnostics SET disposition=?, approval_fingerprint=?, approval_result=? WHERE task=? AND diagnostic_id=?', ('NEW_REQUIREMENT_APPROVED', fingerprint, canonical_json(result), obligation.task, diagnostic_id))
        db.execute('COMMIT')
        return result
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise
