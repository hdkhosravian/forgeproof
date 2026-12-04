"""Conditional offline fixture checks; no witnessed or live delivery authority."""
import math
from dataclasses import dataclass

from forgeproof.authority.policy import SignedDocument
from forgeproof.build.binding import SignedFixtureBuildRecord, verify_fixture_build_signature
from forgeproof.controller.history import _initial_state, deadline_seconds
from forgeproof.core.canonical import parse_json
from forgeproof.storage.sqlite import read_record
from forgeproof.verify.obligations import compile_fixture_plan
from forgeproof.verify.receipts import count_fixture_receipts
from .target import observe_fixture_target


@dataclass(frozen=True)
class FixtureDecision:
    status: str
    obligations: tuple = ()
    target: object = None
    build: object = None


def assess_fixture_packet(controller, principal, task, *, build_record, trusted_builders,
                          excluded_builder_keys, signed_plan, observation, store, drivers,
                          trusted_verifiers, revoked, excluded_verifier_keys, repositories, clock,
                          approved_amendment=None):
    """Evaluate exact, current fixture evidence; the caller must serialize publication."""
    db = controller.connection
    evidence = parse_json(controller._authorized_row(principal, task)[0])
    row = db.execute('SELECT record_digest FROM states WHERE entity=?', (task,)).fetchone()
    if row is None:
        return FixtureDecision('HOLD_STATE')
    state = _initial_state(controller, task, parse_json(read_record(db, row[0])), evidence)
    lifecycle = state.get('lifecycle')
    if lifecycle:
        lifecycle_status = lifecycle.get('status')
        if lifecycle_status == 'canceled':
            return FixtureDecision('HOLD_LIFECYCLE')
        if lifecycle_status == 'active':
            try:
                now = clock()
                if type(now) not in (int, float) or not math.isfinite(now):
                    return FixtureDecision('HOLD_EVIDENCE')
                if now >= deadline_seconds(lifecycle.get('deadline')):
                    return FixtureDecision('HOLD_EXPIRED')
            except (ValueError, TypeError):
                return FixtureDecision('HOLD_EVIDENCE')
    candidate = db.execute('SELECT patch, base FROM candidates WHERE task=?', (task,)).fetchone()
    if candidate is None:
        return FixtureDecision('HOLD_CANDIDATE')
    # Configured role sets are kept disjoint even if the caller omits them from exclusions.
    excluded = tuple(excluded_builder_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys) + tuple(trusted_verifiers.values())
    try:
        build = verify_fixture_build_signature(build_record, trusted_builders=trusted_builders, excluded_keys=excluded)['body']
        subject = build['products'][0]
        if subject['path'] not in state['scope']:
            return FixtureDecision('HOLD_SCOPE')
        if (build['base'] != candidate[1] or build['patch'] != candidate[0] or
                build['tree'] != observation.product_tree or build['patch'] != observation.patch_digest or
                subject['sha256'] != observation.sealed_blob or subject['length'] != observation.artifact_length or
                build['observation']['environment_digest'] != observation.environment_digest or
                store.read(subject['sealed_blob']) != store.read(observation.sealed_blob)):
            return FixtureDecision('HOLD_SUBJECT')
        obligations = compile_fixture_plan(signed_plan, expected_task=task,
            expected_repository=state['submission']['repository'],
            expected_contract=f"contract-{state['contract_version']}", expected_plan=f"plan-{state['plan_version']}",
            policy=controller.policy, delegation=controller.delegation, keys=controller.keys,
            owners=controller.owners, controllers=controller.controllers, drivers=drivers,
            observation=observation, store=store, approved_amendment=approved_amendment)
        if {item.criterion for item in obligations} != set(state['criteria']):
            return FixtureDecision('HOLD_PLAN')
        if state['plan_version'] > 1:
            from forgeproof.core.canonical import canonical_json
            stored = db.execute('SELECT plan_digest, body, signer, signature FROM fixture_plans WHERE task=? AND plan_version=?',
                                (task, state['plan_version'])).fetchone()
            if stored != (obligations[0].plan_digest, canonical_json(signed_plan.body), signed_plan.signer, signed_plan.signature):
                return FixtureDecision('HOLD_PLAN')
        frontier = db.execute('SELECT revision, triaged_through FROM fixture_evidence_state WHERE task=?', (task,)).fetchone()
        if frontier is not None and frontier[0] != frontier[1]:
            return FixtureDecision('HOLD_EVIDENCE_FRONTIER')
        if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND subject=? AND disposition='CONTRADICTION_PENDING'", (task, subject['sha256'])).fetchone():
            return FixtureDecision('HOLD_CONTRADICTION')
        if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND disposition='NEW_REQUIREMENT_PENDING'", (task,)).fetchone():
            return FixtureDecision('HOLD_EVIDENCE_FRONTIER')  # an unapproved requirement may still change the plan
        verifier_exclusions = tuple(excluded_verifier_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys) + tuple(trusted_builders.values())
        if any(count_fixture_receipts(db, item, trusted_verifiers=trusted_verifiers, revoked=revoked,
                                      excluded_keys=verifier_exclusions) < item.repetitions for item in obligations):
            return FixtureDecision('HOLD_COVERAGE')
        target = observe_fixture_target(controller.fixture_grant, policy=controller.policy,
            delegation=controller.delegation, keys=controller.keys, owners=controller.owners,
            controllers=controller.controllers, request=evidence['admission']['body']['request'],
            repositories=repositories, clock=clock)
        if target.expected != build['base'] or target.status != 'MATCHED_AT_OBSERVATION':
            return FixtureDecision('HOLD_TARGET')
        return FixtureDecision('READY_FIXTURE', obligations, target, build)
    except (ValueError, KeyError, TypeError, OSError):
        return FixtureDecision('HOLD_EVIDENCE')


def publish_fixture_packet(controller, principal, task, intent, *, recipients, access_until, base_bundle, **inputs):
    """Publish one unwitnessed fixture packet after checks in the same DB transaction.

    This is not a production mailbox or a read capability. ``recipients`` is
    trusted operator configuration; it is never taken from candidate output.
    """
    import hashlib
    from dataclasses import asdict
    from datetime import datetime, timezone
    from forgeproof.core.canonical import canonical_json
    from forgeproof.core.records import canonical_record
    from forgeproof.storage.sqlite import StateConflict, _require_foreign_keys, compare_and_append_in_transaction
    from forgeproof.verify.invoke import FixtureInvocation
    from forgeproof.verify.receipts import SignedFixtureReceipt, verify_fixture_receipt

    if (type(principal) is not str or not principal or type(intent) is not str or not intent or
            type(recipients) is not dict or type(recipients.get(principal)) is not str or not recipients[principal]):
        raise ValueError('invalid fixture recipient configuration')
    recipient = recipients[principal]
    if (type(access_until) is not int or access_until < 0 or access_until >= 2**53 or type(base_bundle) is not bytes or
            hashlib.sha256(base_bundle).hexdigest() != 'f6ab5bbe3b47059501cdbf3d5c0460ef0e14f7e2109b6602b957b220e26550cd'):
        raise ValueError('invalid fixture access window or base bundle')
    build_record = inputs.get('build_record')
    signed_plan = inputs.get('signed_plan')
    if (type(build_record) is not SignedFixtureBuildRecord or
            not isinstance(signed_plan, SignedDocument) or type(signed_plan.signature) is not bytes):
        raise ValueError('invalid fixture publication evidence')
    db = controller.connection
    _require_foreign_keys(db)
    db.execute('BEGIN IMMEDIATE')
    try:
        controller._authorized_row(principal, task)
        fingerprint = hashlib.sha256(canonical_json({'task': task, 'principal': principal, 'intent': intent,
            'recipient': recipient, 'access_until': access_until, 'base_bundle_sha256': hashlib.sha256(base_bundle).hexdigest(), 'build': build_record.digest, 'plan': signed_plan.body,
            'plan_signer': signed_plan.signer, 'plan_signature': signed_plan.signature.hex()})).hexdigest()
        previous = db.execute('SELECT principal, intent, fingerprint FROM fixture_packets WHERE task=? OR (principal=? AND intent=?)', (task, principal, intent)).fetchone()
        if previous:
            if previous != (principal, intent, fingerprint):
                raise StateConflict('fixture publication identity reused')
            db.execute('COMMIT')
            return {'status': 'PUBLISHED_FIXTURE'}
        decision = assess_fixture_packet(controller, principal, task, **inputs)
        if decision.status != 'READY_FIXTURE':
            db.execute('COMMIT')
            return {'status': decision.status}
        exclusions = tuple(inputs['excluded_verifier_keys']) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys) + tuple(inputs['trusted_builders'].values())
        receipt_ids = []
        for obligation in decision.obligations:
            rows = db.execute('SELECT canonical, digest, signer, signature, observation FROM fixture_receipts WHERE task=? AND criterion=?', (task, obligation.criterion)).fetchall()
            for canonical, digest, signer, signature, raw in rows:
                try:
                    observed = FixtureInvocation(**parse_json(raw))
                    receipt = SignedFixtureReceipt(canonical, digest, signer, signature, observed)
                    verify_fixture_receipt(receipt, obligation, trusted_verifiers=inputs['trusted_verifiers'],
                                           revoked=inputs['revoked'], excluded_keys=exclusions)
                    if observed.outcome == 'PASS':
                        receipt_ids.append(digest)
                except (TypeError, ValueError):
                    continue
        state = db.execute('SELECT version, record_digest FROM states WHERE entity=?', (task,)).fetchone()
        packet = hashlib.sha256(('forgeproof.fixture-packet.v1\0' + task + '\0' + intent).encode()).hexdigest()
        target = decision.target
        if access_until <= target.observed_at:
            db.execute('COMMIT')
            return {'status': 'HOLD_ACCESS_WINDOW'}
        patch_store = controller.attempt.store if controller.attempt is not None else inputs['store']
        patch = patch_store.read(decision.build['patch'])
        store = inputs['store']
        patch_blob = store.seal(store.stage(patch))
        base_blob = store.seal(store.stage(base_bundle))
        build_blob = store.seal(store.stage(build_record.canonical))
        frontier = db.execute('SELECT revision, triaged_through FROM fixture_evidence_state WHERE task=?', (task,)).fetchone() or (0, 0)
        if frontier[0] != frontier[1]:
            db.execute('COMMIT')
            return {'status': 'HOLD_EVIDENCE_FRONTIER'}
        body = {'packet': packet, 'packet_version': 1, 'task': task, 'recipient': recipient,
            'contract': decision.obligations[0].contract, 'plan': decision.obligations[0].plan,
            'target': target.ref, 'observed_at': datetime.fromtimestamp(target.observed_at, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'patch': decision.build['patch'], 'tree': decision.build['tree'], 'build': build_record.digest,
            'subject': decision.build['products'][0]['sha256'],
            'obligations': [asdict(item) for item in decision.obligations], 'receipts': sorted(receipt_ids),
            'quality': 'FIXTURE_COVERED', 'limitations': ['unwitnessed fixture; not production authority'],
            'validity': {'target_status': target.status, 'target_object': target.observed,
                         'evidence_revision': frontier[0], 'triaged_through': frontier[1],
                         'access_until': access_until, 'base_bundle_blob': base_blob,
                         'patch_blob': patch_blob, 'build_blob': build_blob,
                         'build_signer': build_record.signer,
                         'build_signature': build_record.signature.hex()}}
        manifest, _ = canonical_record(canonical_json({'type': 'DeliveryManifest', 'version': 1, 'body': body}))
        blob = store.seal(store.stage(manifest))
        if store.read(blob) != manifest:
            raise ValueError('fixture manifest changed')
        sequence = compare_and_append_in_transaction(db, task, state[0], state[1], 'fixture-packet:' + packet)
        db.execute('INSERT INTO blob_refs VALUES (?, ?, ?)', (sequence, blob, len(manifest)))
        db.execute('INSERT INTO outbox(event_sequence, notification_key, blob_digest) VALUES (?, ?, ?)', (sequence, 'fixture-packet:' + packet, blob))
        db.execute('INSERT INTO fixture_packets VALUES (?, ?, ?, ?, ?, ?, ?)', (task, principal, intent, fingerprint, recipient, blob, sequence))
        db.execute('COMMIT')
        return {'status': 'PUBLISHED_FIXTURE'}
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise
