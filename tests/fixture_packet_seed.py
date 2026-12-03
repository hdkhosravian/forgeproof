"""Independently build and verify a public positive-only packet for TUI tests."""
import hashlib
import subprocess
import time
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.build.binding import sign_fixture_build
from forgeproof.build.fixture import BASE, observe_fixture_environment
from forgeproof.build.supervised import capture_fixture_build, start_fixture_build
from forgeproof.controller.attempt import FakeAttempt
from forgeproof.controller.submit import SubmitController
from forgeproof.delivery.eligibility import publish_fixture_packet
from forgeproof.gateway.fake import FakeGateway
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.sqlite import open_store
from forgeproof.verify.invoke import FixtureVerifier
from forgeproof.verify.receipts import FixtureReceiptIssuer, accept_fixture_receipt
from test_fixture_receipts import DRIVER

ROOT = Path(__file__).resolve().parents[1]


class _SeedSigner:
    def __init__(self, seed):
        self._seed = seed
        self._public = ed25519_public_key_from_private(seed)

    def sign(self, data):
        return ed25519_sign(self._seed, data)


def public(key):
    return key._public


def keys():
    private = {name: _SeedSigner(bytes([n]) * 32)
               for n, name in enumerate(('owner', 'controller', 'verifier', 'builder'), 1)}
    return private, {name: public(key) for name, key in private.items()}


def seed(root, task, *, negatives=False):
    root = Path(root)
    repo = root / ('independent-builder-' + task + '.git')
    subprocess.run(['git', 'clone', '-q', '--bare', '-b', 'main',
                    str(ROOT / 'fixtures/reference/base.bundle'), str(repo)], check=True)
    private, public_keys = keys()
    def signed(name, purpose, body):
        return SignedDocument(body, name, private[name].sign(signing_bytes(purpose, body)))
    policy = signed('owner', 'policy', {'repository': 'fixture', 'scope': ['next_integer.py'], 'criteria': ['successor']})
    grant = signed('owner', 'fixture_grant', {'repository': 'fixture', 'base': BASE, 'ref': 'refs/heads/main',
        'target': 'linux-x86_64', 'read_scope': ['next_integer.py'], 'write_scope': ['next_integer.py']})
    store = BlobStore(root / 'fixture-store')
    db = open_store(root / 'controller.db')
    patch = (ROOT / 'fixtures/reference/fake-proposal.patch').read_bytes()
    environment = observe_fixture_environment()
    session = start_fixture_build(repo, BASE, patch, allowed_paths={'next_integer.py'},
                                  expected_environment=environment, output_parent=root)
    try:
        if session.wait() != 0:
            raise RuntimeError('synthetic builder failed')
        build = sign_fixture_build(session, store, repository=repo, commit=BASE, patch=patch,
            allowed_paths={'next_integer.py'}, expected_environment=environment, signer='builder',
            sign=private['builder'].sign, trusted_builders={'builder': public_keys['builder']},
            excluded_keys=(public_keys['owner'], public_keys['controller'], public_keys['verifier']))
        observation = capture_fixture_build(session, store)
        plan_body = {'task': task, 'repository': 'fixture', 'base': BASE, 'contract': 'contract-1', 'plan': 'plan-1',
            'criteria': [{'id': 'successor', 'description': 'public positive case only', 'driver': 'positive',
                'driver_sha256': hashlib.sha256(DRIVER).hexdigest(), 'assurance': 'A2', 'repetitions': 1,
                'freshness': 'fresh-invocation'}]}
        plan = signed('owner', 'verification_plan', plan_body)
        trust = {'verifier': public_keys['verifier']}
        excluded = (public_keys['owner'], public_keys['controller'], public_keys['builder'])
        verifier = FixtureVerifier(store)
        issuer = FixtureReceiptIssuer(verifier, signer='verifier', sign=private['verifier'].sign,
            trusted_verifiers=trust, revoked=set(), excluded_keys=excluded, policy=policy, delegation=None,
            keys=public_keys, owners={'owner'}, controllers={'controller'}, drivers={'positive': DRIVER},
            task=task, repository='fixture', contract='contract-1', plan='plan-1')
        issued = issuer.issue(plan, observation, 'successor')
        if issued.receipt is None or issued.observation.outcome != 'PASS':
            raise RuntimeError('positive synthetic verifier did not pass')
        accept_fixture_receipt(db, issued.receipt, issued.obligation, trusted_verifiers=trust,
                               revoked=set(), excluded_keys=excluded)
        controller = SubmitController(db, repositories={'fixture-owner': {'fixture'}}, policy=policy,
            delegation=None, keys=public_keys, owners={'owner'}, controllers={'controller'}, controller='controller',
            sign=private['controller'].sign, release='offline-fixture', fixture_grant=grant,
            attempt=FakeAttempt(store, FakeGateway(), patch))
        args = dict(recipients={'fixture-owner': 'fixture-owner'}, access_until=int(time.time()) + 3600,
            base_bundle=(ROOT / 'fixtures/reference/base.bundle').read_bytes(), build_record=build,
            trusted_builders={'builder': public_keys['builder']}, excluded_builder_keys=(), signed_plan=plan,
            observation=observation, store=store, drivers={'positive': DRIVER}, trusted_verifiers=trust,
            revoked=set(), excluded_verifier_keys=(), repositories={'fixture': repo}, clock=lambda: int(time.time()))
        def publish(**changes):
            return publish_fixture_packet(controller, 'fixture-owner', task, 'packet-' + task, **{**args, **changes})
        if negatives:
            from dataclasses import replace
            from forgeproof.build.fixture import BuildFailure
            from forgeproof.verify.triage import ingest_fixture_diagnostic
            # Reusing the same output path with different sealed bytes must not bind
            # to the previously signed BuildRecord and receipt.
            changed = store.seal(store.stage(b'changed synthetic artifact'))
            altered = replace(observation, sealed_blob=changed, artifact_sha256=changed, source_sha256=changed)
            assert publish(observation=altered) == {'status': 'HOLD_SUBJECT'}
            # A build under a scope excluding the only changed path must fail
            # before a builder can sign or a packet can be published.
            wrong_scope = start_fixture_build(repo, BASE, patch, allowed_paths={'other.txt'},
                expected_environment=environment, output_parent=root)
            try:
                assert wrong_scope.wait() != 0
                try:
                    capture_fixture_build(wrong_scope, store)
                    raise AssertionError('out-of-scope build was captured')
                except BuildFailure:
                    pass
            finally:
                wrong_scope.close()
            evidence_blob = store.seal(store.stage(b'synthetic contradiction evidence'))
            def diagnostic(identity, kind):
                body = {'id': identity, 'task': task, 'subject': issued.obligation.subject_digest,
                        'criterion': issued.obligation.criterion, 'kind': kind,
                        'definition': issued.obligation.definition_digest, 'evidence': evidence_blob}
                return signed('verifier', 'diagnostic', body)
            common = dict(store=store, trusted_verifiers=trust, revoked=set(), excluded_keys=excluded)
            irrelevant = ingest_fixture_diagnostic(controller, 'fixture-owner', diagnostic('spurious', 'irrelevant'),
                                                   issued.obligation, **common)
            assert irrelevant['disposition'] == 'IRRELEVANT_CLOSED'
            contradiction = ingest_fixture_diagnostic(controller, 'fixture-owner', diagnostic('contradiction', 'contradiction'),
                                                      issued.obligation, **common)
            assert contradiction['disposition'] == 'CONTRADICTION_PENDING'
            assert publish() == {'status': 'HOLD_CONTRADICTION'}
            assert db.execute('SELECT COUNT(*) FROM fixture_packets WHERE task=?', (task,)).fetchone()[0] == 0
            assert db.execute('SELECT COUNT(*) FROM fixture_read_grants WHERE task=?', (task,)).fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM outbox o JOIN events e ON e.sequence=o.event_sequence WHERE e.entity=? AND o.notification_key LIKE 'fixture-packet:%'", (task,)).fetchone()[0] == 0
            return {'subject': observation.sealed_blob, 'tree': observation.product_tree, 'keys': public_keys}
        outcome = publish()
        if outcome != {'status': 'PUBLISHED_FIXTURE'}:
            raise RuntimeError('packet fixture held: ' + str(outcome))
        return {'subject': observation.sealed_blob, 'tree': observation.product_tree, 'keys': public_keys}
    finally:
        session.close()
        db.close()


def withdraw(root, task):
    from forgeproof.delivery.reads import withdraw_fixture_packet
    private, public_keys = keys()
    body = {'repository': 'fixture', 'scope': ['next_integer.py'], 'criteria': ['successor']}
    policy = SignedDocument(body, 'owner', private['owner'].sign(signing_bytes('policy', body)))
    db = open_store(Path(root) / 'controller.db')
    try:
        controller = SubmitController(db, repositories={'fixture-owner': {'fixture'}}, policy=policy,
            delegation=None, keys=public_keys, owners={'owner'}, controllers={'controller'}, controller='controller',
            sign=private['controller'].sign, release='offline-fixture')
        withdraw_fixture_packet(controller, 'fixture-owner', task, reason='test withdrawal')
    finally:
        db.close()
