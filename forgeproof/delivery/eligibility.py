"""Conditional offline fixture checks; no witnessed or live delivery authority."""
from dataclasses import dataclass

from forgeproof.build.binding import verify_fixture_build_signature
from forgeproof.controller.history import _initial_state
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
    candidate = db.execute('SELECT patch, base FROM candidates WHERE task=?', (task,)).fetchone()
    if candidate is None:
        return FixtureDecision('HOLD_CANDIDATE')
    # Configured role sets are kept disjoint even if the caller omits them from exclusions.
    excluded = tuple(excluded_builder_keys) + tuple(controller.keys[n] for n in controller.owners | controller.controllers if n in controller.keys) + tuple(trusted_verifiers.values())
    try:
        build = verify_fixture_build_signature(build_record, trusted_builders=trusted_builders, excluded_keys=excluded)['body']
        subject = build['products'][0]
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
        if db.execute("SELECT 1 FROM fixture_diagnostics WHERE task=? AND subject=? AND disposition='CONTRADICTION_PENDING'", (task, subject['sha256'])).fetchone():
            return FixtureDecision('HOLD_CONTRADICTION')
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
