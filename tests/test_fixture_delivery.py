"""Fixture delivery gates use observed, independently signed inputs."""
import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.build.binding import sign_fixture_build
from forgeproof.build.fixture import BASE, observe_fixture_environment
from forgeproof.build.supervised import start_fixture_build
from forgeproof.delivery.eligibility import assess_fixture_packet
from forgeproof.authority.policy import SignedDocument, signing_bytes
import test_fixture_receipts as fixtures


class FixtureDeliveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.FixtureReceiptLedgerTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.FixtureReceiptLedgerTest.tearDownClass()

    def setUp(self):
        self.fx = fixtures.FixtureReceiptLedgerTest('runTest')
        self.fx.setUp()
        self.issued = self.fx.issue()
        self.fx.accept(self.issued.receipt, self.issued.obligation)
        private = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.builder_trust = {'builder': public}
        environment = observe_fixture_environment()
        session = start_fixture_build(self.fx.build.repo, BASE, self.fx.task_fixture.proposal,
            allowed_paths={'next_integer.py'}, expected_environment=environment, output_parent=self.fx.build.root)
        try:
            self.assertEqual(session.wait(), 0)
            self.build_record = sign_fixture_build(session, self.fx.build.store,
                repository=self.fx.build.repo, commit=BASE, patch=self.fx.task_fixture.proposal,
                allowed_paths={'next_integer.py'}, expected_environment=environment,
                signer='builder', sign=private.sign, trusted_builders=self.builder_trust,
                excluded_keys=tuple(self.fx.service.keys.values()) + tuple(self.fx.trust.values()))
            self.observation = self.fx.build.observation
        finally:
            session.close()
        self.plan = self.fx.task_fixture.sign('owner', 'verification_plan', self.fx.plan)

    def tearDown(self):
        self.fx.tearDown()

    def assess(self, **changes):
        args = dict(build_record=self.build_record, trusted_builders=self.builder_trust,
            excluded_builder_keys=(), signed_plan=self.plan, observation=self.observation,
            store=self.fx.build.store, drivers={'positive-driver': fixtures.DRIVER},
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_verifier_keys=(),
            repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)
        args.update(changes)
        return assess_fixture_packet(self.fx.service, 'alice', self.fx.task, **args)

    def test_exact_evidence_ready_and_invalid_subject_held(self):
        self.assertEqual(self.assess().status, 'READY_FIXTURE')
        self.assertEqual(self.assess(observation=replace(self.observation, sealed_blob='0' * 64)).status, 'HOLD_SUBJECT')
        self.assertEqual(self.assess(build_record=replace(self.build_record, signature=bytes(64))).status, 'HOLD_EVIDENCE')
        self.assertEqual(self.assess(repositories={'fixture': self.fx.build.repo / 'missing'}).status, 'HOLD_TARGET')
        self.fx.revoked.add('verifier')
        self.assertEqual(self.assess().status, 'HOLD_EVIDENCE')

    def test_independent_contradiction_holds(self):
        from forgeproof.verify.triage import ingest_fixture_diagnostic
        obligation = self.issued.obligation
        evidence = self.fx.build.store.seal(self.fx.build.store.stage(b'counterexample'))
        body = {'id': 'diagnostic-1', 'task': obligation.task, 'subject': obligation.subject_digest,
                'criterion': obligation.criterion, 'kind': 'contradiction',
                'definition': obligation.definition_digest, 'evidence': evidence}
        doc = SignedDocument(body, 'verifier', self.fx.private.sign(signing_bytes('diagnostic', body)))
        ingest_fixture_diagnostic(self.fx.service, 'alice', doc, obligation, store=self.fx.build.store,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded)
        self.assertEqual(self.assess().status, 'HOLD_CONTRADICTION')
        from forgeproof.delivery.eligibility import publish_fixture_packet
        result = publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'held',
            recipients={'alice': 'reviewer'}, access_until=5000, base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(), build_record=self.build_record, trusted_builders=self.builder_trust,
            excluded_builder_keys=(), signed_plan=self.plan, observation=self.observation,
            store=self.fx.build.store, drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust,
            revoked=self.fx.revoked, excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)
        self.assertEqual(result, {'status': 'HOLD_CONTRADICTION'})
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 0)

    def test_publication_is_atomic_replay_safe_and_status_has_no_capability(self):
        from forgeproof.delivery.eligibility import publish_fixture_packet
        args = dict(build_record=self.build_record, trusted_builders=self.builder_trust,
            excluded_builder_keys=(), signed_plan=self.plan, observation=self.observation,
            store=self.fx.build.store, drivers={'positive-driver': fixtures.DRIVER},
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_verifier_keys=(),
            repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234,
            recipients={'alice': 'reviewer'}, access_until=5000, base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes())
        def publish(**changes):
            return publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'publish-1', **{**args, **changes})
        import os
        import subprocess
        from pathlib import Path
        moved = Path(self.fx.task_fixture.temp.name) / 'moved.git'
        subprocess.run(['git', 'clone', '-q', '--bare', str(self.fx.build.repo), str(moved)], check=True)
        env = dict(os.environ, GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                   GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        tree = subprocess.check_output(['git', '--git-dir', str(moved), 'rev-parse', BASE + '^{tree}']).decode().strip()
        newer = subprocess.check_output(['git', '--git-dir', str(moved), 'commit-tree', tree, '-p', BASE, '-m', 'moved'], env=env).decode().strip()
        subprocess.run(['git', '--git-dir', str(moved), 'update-ref', 'refs/heads/main', newer, BASE], check=True)
        self.assertEqual(publish(repositories={'fixture': moved}), {'status': 'HOLD_TARGET'})
        self.assertEqual(publish(repositories={'fixture': self.fx.build.repo / 'missing'}), {'status': 'HOLD_TARGET'})
        self.assertEqual(publish(observation=replace(self.observation, sealed_blob='0' * 64)), {'status': 'HOLD_SUBJECT'})
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 0)
        before = self.fx.db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0]
        expected = {'status': 'PUBLISHED_FIXTURE'}
        self.assertEqual(publish(), expected)
        self.assertEqual(publish(), expected)
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 1)
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0], before + 1)
        row = self.fx.db.execute('SELECT manifest_blob, recipient FROM fixture_packets').fetchone()
        from forgeproof.core.canonical import parse_json
        manifest = parse_json(self.fx.build.store.read(row[0]))
        self.assertEqual(row[1], 'reviewer')
        self.assertEqual(manifest['body']['subject'], self.issued.obligation.subject_digest)
        self.assertEqual(manifest['body']['receipts'], [self.issued.receipt.digest])
        self.assertNotIn(row[0], repr(expected))
        with self.assertRaises((LookupError, ValueError)):
            publish_fixture_packet(self.fx.service, 'mallory', self.fx.task, 'attack', **{**args, 'recipients': {'mallory': 'reviewer'}})
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_packets').fetchone()[0], 1)

    def test_published_bundle_reconstructs_the_tested_tree_after_shutdown(self):
        import hashlib
        import subprocess
        from pathlib import Path
        from forgeproof.core.canonical import parse_json
        from forgeproof.delivery.eligibility import publish_fixture_packet
        self.fx.service.complete_fake_attempt('alice', self.fx.task, 'complete', 1)
        result = publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'bundle',
            recipients={'alice': 'reviewer'}, access_until=5000,
            base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(),
            build_record=self.build_record, trusted_builders=self.builder_trust, excluded_builder_keys=(),
            signed_plan=self.plan, observation=self.observation, store=self.fx.build.store,
            drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked,
            excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)
        self.assertEqual(result['status'], 'PUBLISHED_FIXTURE')
        from forgeproof.delivery.reads import read_fixture_packet
        packet = read_fixture_packet(self.fx.db, self.fx.build.store, self.fx.task, 'reviewer',
                                     authorize=lambda recipient, task: True, clock=lambda: 1235)
        manifest = parse_json(packet['manifest'])['body']
        validity = manifest['validity']
        from forgeproof.build.binding import SignedFixtureBuildRecord, verify_fixture_build_signature
        record = SignedFixtureBuildRecord(packet['build_record'], manifest['build'], validity['build_signer'],
                                          bytes.fromhex(validity['build_signature']))
        verify_fixture_build_signature(record, trusted_builders=self.builder_trust,
                                       excluded_keys=tuple(self.fx.service.keys.values()) + tuple(self.fx.trust.values()))
        root = Path(self.fx.task_fixture.temp.name)
        bundle = root / 'base.bundle'
        bundle.write_bytes(packet['base_bundle'])
        checkout = root / 'reconstruction'
        subprocess.run(['git', 'clone', '-q', '-b', 'main', str(bundle), str(checkout)], check=True)
        patch = packet['patch']
        subprocess.run(['git', '-C', str(checkout), 'apply', '--index'], input=patch, check=True)
        tree = subprocess.check_output(['git', '-C', str(checkout), 'write-tree']).decode().strip()
        self.assertEqual(tree, manifest['tree'])
        source = subprocess.check_output(['git', '-C', str(checkout), 'show', tree + ':next_integer.py'])
        artifact = packet['subject']
        self.assertEqual(hashlib.sha256(artifact).hexdigest(), manifest['subject'])
        self.assertEqual(source, artifact)

    def test_scoped_reads_expiry_withdrawal_and_integrity(self):
        from forgeproof.delivery.eligibility import publish_fixture_packet
        from forgeproof.delivery.reads import read_fixture_packet, withdraw_fixture_packet
        result = publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'read-test',
            recipients={'alice': 'reviewer'}, access_until=5000,
            base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(),
            build_record=self.build_record, trusted_builders=self.builder_trust, excluded_builder_keys=(),
            signed_plan=self.plan, observation=self.observation, store=self.fx.build.store,
            drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked,
            excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)
        self.assertEqual(result['status'], 'PUBLISHED_FIXTURE')
        def read(recipient='reviewer', now=1235, allowed=True):
            return read_fixture_packet(self.fx.db, self.fx.build.store, self.fx.task, recipient,
                                       authorize=lambda recipient, task: allowed, clock=lambda: now)
        for parameters in ({'recipient': 'foreign'}, {'now': 5000}, {'allowed': False}):
            with self.subTest(parameters=parameters), self.assertRaises(LookupError):
                read(**parameters)
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 0)
        self.assertIn('subject', read())
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 1)
        withdraw_fixture_packet(self.fx.service, 'alice', self.fx.task, reason='fixture withdrawal')
        withdraw_fixture_packet(self.fx.service, 'alice', self.fx.task, reason='fixture withdrawal')
        with self.assertRaises(LookupError):
            read()
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 1)

    def test_corrupt_blob_does_not_create_grant(self):
        from forgeproof.delivery.eligibility import publish_fixture_packet
        from forgeproof.delivery.reads import read_fixture_packet
        publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'corrupt',
            recipients={'alice': 'reviewer'}, access_until=5000,
            base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(),
            build_record=self.build_record, trusted_builders=self.builder_trust, excluded_builder_keys=(),
            signed_plan=self.plan, observation=self.observation, store=self.fx.build.store,
            drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked,
            excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: 1234)
        path = self.fx.build.store.blobs / self.issued.obligation.subject_digest
        original = path.read_bytes()
        path.chmod(0o600)
        try:
            path.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                read_fixture_packet(self.fx.db, self.fx.build.store, self.fx.task, 'reviewer',
                                    authorize=lambda recipient, task: True, clock=lambda: 1235)
            self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 0)
        finally:
            path.write_bytes(original)
            path.chmod(0o400)

    def test_socket_packet_fetch_is_scoped_and_returns_exact_bytes(self):
        import base64
        import json
        import os
        import subprocess
        import sys
        import time
        from pathlib import Path
        from forgeproof.delivery.eligibility import publish_fixture_packet
        from forgeproof.delivery.reads import read_fixture_packet, withdraw_fixture_packet

        publish_fixture_packet(self.fx.service, 'alice', self.fx.task, 'socket-read',
            recipients={'alice': 'alice'}, access_until=int(time.time()) + 3600,
            base_bundle=(fixtures.obligation_fixtures.ROOT / 'fixtures/reference/base.bundle').read_bytes(),
            build_record=self.build_record, trusted_builders=self.builder_trust, excluded_builder_keys=(),
            signed_plan=self.plan, observation=self.observation, store=self.fx.build.store,
            drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked,
            excluded_verifier_keys=(), repositories={'fixture': self.fx.build.repo}, clock=lambda: int(time.time()))
        with self.assertRaises(ValueError):
            read_fixture_packet(self.fx.db, self.fx.build.store, self.fx.task, 'alice',
                                authorize=lambda *_: True, clock=lambda: int(time.time()), max_total=1)
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 0)
        root = Path(self.fx.task_fixture.temp.name)
        sock = root / 'read.sock'
        def start(principal):
            process = subprocess.Popen([sys.executable, '-m', 'forgeproof.transport.fixture_server',
                '--socket', str(sock), '--db', str(root / 'state.db'), '--principal', principal,
                '--fixture-store', str(self.fx.build.store.root)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(process.stdout.readline().strip(), 'READY')
            return process
        def fetch():
            return subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(sock),
                                   'fetch', '--task', self.fx.task, '--recipient', 'alice',
                                   '--builder-id', 'builder', '--builder-key', self.builder_trust['builder'].hex(),
                                   '--excluded-key', self.fx.service.keys['owner'].hex(),
                                   '--excluded-key', self.fx.service.keys['controller'].hex(),
                                   '--excluded-key', self.fx.trust['verifier'].hex()], stdout=subprocess.PIPE, check=False)
        server = start('mallory')
        try:
            self.assertNotEqual(fetch().returncode, 0)
            self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 0)
        finally:
            server.terminate()
            server.communicate(timeout=5)
        server = start('alice')
        try:
            result = fetch()
            self.assertEqual(result.returncode, 0)
            bundle = {key: base64.b64decode(value, validate=True) for key, value in json.loads(result.stdout)['result'].items()}
            self.assertEqual(bundle['subject'], self.fx.build.store.read(self.issued.obligation.subject_digest))
            self.assertEqual(bundle['patch'], self.fx.task_fixture.proposal)
            from forgeproof.delivery.verify_packet import verify_fixture_bundle
            encoded = json.loads(result.stdout)['result']
            bad = {**encoded, 'subject': base64.b64encode(b'substituted').decode()}
            with self.assertRaises(ValueError):
                verify_fixture_bundle(bad, expected_task=self.fx.task, expected_recipient='alice',
                    trusted_builders=self.builder_trust, excluded_keys=self.fx.excluded)
            with self.assertRaises(ValueError):
                verify_fixture_bundle(encoded, expected_task=self.fx.task, expected_recipient='alice',
                    trusted_builders={'builder': self.fx.trust['verifier']}, excluded_keys=self.fx.excluded)
            self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 1)
            withdraw_fixture_packet(self.fx.service, 'alice', self.fx.task, reason='withdrawn')
            self.assertNotEqual(fetch().returncode, 0)
            self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_read_grants').fetchone()[0], 1)
        finally:
            server.terminate()
            server.communicate(timeout=5)
