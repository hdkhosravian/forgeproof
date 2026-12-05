"""Credential-free local server for the pinned synthetic controller fixture only."""
import argparse
import os
import signal

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.submit import SubmitController
from forgeproof.storage.sqlite import open_store
from .unix import FixtureSocketServer


# Public positive-case driver of the synthetic fixture; the same bytes the tests use.
_DRIVER = b'''import subprocess, sys
result = subprocess.run([sys.executable, "-I", "-S", sys.argv[1], "4"], capture_output=True, timeout=3)
ok = result.returncode == 0 and result.stdout == b"5\\n"
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
'''


def _build_pipeline(args, private, keys):
    import hashlib
    import subprocess
    from pathlib import Path
    from importlib import resources
    from forgeproof.controller.attempt import BASE
    from forgeproof.controller.pipeline import FixturePipeline
    from forgeproof.storage.blobs import BlobStore

    if not args.fixture_store:
        raise ValueError('pipeline requires fixture store')
    work = Path(args.fixture_store).resolve().parent
    bundle = resources.files('forgeproof.fixtures_data').joinpath('base.bundle').read_bytes()
    repo = work / 'fixture-repo.git'
    if not repo.exists():
        bundle_path = work / 'base.bundle'
        bundle_path.write_bytes(bundle)
        subprocess.run(['git', 'clone', '-q', '--bare', '-b', 'main', str(bundle_path), str(repo)], check=True)
    drivers = {'positive': _DRIVER}
    driver_sha = hashlib.sha256(_DRIVER).hexdigest()

    def plan_factory(task_id, state):
        body = {'task': task_id, 'repository': 'fixture', 'base': BASE,
                'contract': f"contract-{state['contract_version']}", 'plan': f"plan-{state['plan_version']}",
                'criteria': [{'id': 'successor', 'description': 'public positive case', 'driver': 'positive',
                              'driver_sha256': driver_sha, 'assurance': 'A2', 'repetitions': 1,
                              'freshness': 'fresh-invocation'}]}
        return SignedDocument(body, 'owner', ed25519_sign(private['owner'], signing_bytes('verification_plan', body)))

    return FixturePipeline(
        repository_path=repo, base_bundle=bundle, store=BlobStore(args.fixture_store),
        builder_id='builder', builder_sign=lambda msg: ed25519_sign(private['builder'], msg),
        trusted_builders={'builder': keys['builder']},
        verifier_id='verifier', verifier_sign=lambda msg: ed25519_sign(private['verifier'], msg),
        trusted_verifiers={'verifier': keys['verifier']},
        drivers=drivers, signed_plan_factory=plan_factory,
        recipients={args.principal: args.principal}, repositories={'fixture': repo}, output_parent=work)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--db', required=True)
    parser.add_argument('--peer-uid', type=int, default=os.geteuid())
    parser.add_argument('--principal', default='fixture-owner')
    parser.add_argument('--fixture-store')
    parser.add_argument('--fake-attempt', action='store_true')
    parser.add_argument('--pipeline', action='store_true',
                        help='after submit, build, verify and publish a packet (needs --fake-attempt and --fixture-store; needs git)')
    args = parser.parse_args()
    private = {name: bytes([n]) * 32 for n, name in enumerate(('owner', 'controller', 'verifier', 'builder'), 1)}
    keys = {name: ed25519_public_key_from_private(seed) for name, seed in private.items()}
    policy_body = {'repository': 'fixture', 'scope': ['next_integer.py'], 'criteria': ['successor']}
    policy = SignedDocument(policy_body, 'owner', ed25519_sign(private['owner'], signing_bytes('policy', policy_body)))
    db = open_store(args.db)
    server = None
    try:
        grant = None
        attempt = None
        pipeline = None
        if args.fake_attempt:
            if not args.fixture_store:
                raise ValueError('fake attempt requires fixture store')
            from importlib import resources
            from forgeproof.controller.attempt import BASE, FakeAttempt
            from forgeproof.gateway.fake import FakeGateway
            from forgeproof.storage.blobs import BlobStore
            grant_body = {'repository': 'fixture', 'base': BASE, 'ref': 'refs/heads/main', 'target': 'linux-x86_64',
                          'read_scope': ['next_integer.py'], 'write_scope': ['next_integer.py']}
            grant = SignedDocument(grant_body, 'owner', ed25519_sign(private['owner'], signing_bytes('fixture_grant', grant_body)))
            patch = resources.files('forgeproof.fixtures_data').joinpath('fake-proposal.patch').read_bytes()
            attempt = FakeAttempt(BlobStore(args.fixture_store), FakeGateway(), patch)
            if args.pipeline:
                pipeline = _build_pipeline(args, private, keys)
        controller = SubmitController(db, repositories={args.principal: {'fixture'}}, policy=policy,
            delegation=None, keys=keys, owners={'owner'}, controllers={'controller'}, controller='controller',
            sign=lambda msg: ed25519_sign(private['controller'], msg), release='offline-fixture', fixture_grant=grant, attempt=attempt, pipeline=pipeline)
        packet_reader = None
        if args.fixture_store:
            import base64
            import time
            from forgeproof.delivery.reads import read_fixture_packet
            from forgeproof.storage.blobs import BlobStore
            store = BlobStore(args.fixture_store)
            def packet_reader(principal, task):
                def authorized(recipient, requested_task):
                    controller._authorized_row(recipient, requested_task)
                    return True
                packet = read_fixture_packet(db, store, task, principal, authorize=authorized,
                                             clock=lambda: int(time.time()), max_total=40000)
                return {key: base64.b64encode(value).decode('ascii') for key, value in packet.items()}
        server = FixtureSocketServer(args.socket, controller, principal=args.principal,
                                     allowed_uid=args.peer_uid, packet_reader=packet_reader)
        def stop(_signal, _frame):
            raise SystemExit(0)
        signal.signal(signal.SIGTERM, stop)
        print('READY', flush=True)
        while True:
            server.serve_once()
    finally:
        if server is not None:
            server.close()
        db.close()


if __name__ == '__main__':
    main()
