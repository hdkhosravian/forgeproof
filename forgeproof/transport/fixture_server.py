"""Credential-free local server for the pinned synthetic controller fixture only."""
import argparse
import os
import signal

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.submit import SubmitController
from forgeproof.storage.sqlite import open_store
from .unix import FixtureSocketServer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--db', required=True)
    parser.add_argument('--peer-uid', type=int, default=os.geteuid())
    parser.add_argument('--principal', default='fixture-owner')
    parser.add_argument('--fixture-store')
    parser.add_argument('--fake-attempt', action='store_true')
    args = parser.parse_args()
    private = {name: bytes([n]) * 32 for n, name in enumerate(('owner', 'controller'), 1)}
    keys = {name: ed25519_public_key_from_private(seed) for name, seed in private.items()}
    policy_body = {'repository': 'fixture', 'scope': ['next_integer.py'], 'criteria': ['successor']}
    policy = SignedDocument(policy_body, 'owner', ed25519_sign(private['owner'], signing_bytes('policy', policy_body)))
    db = open_store(args.db)
    server = None
    try:
        grant = None
        attempt = None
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
        controller = SubmitController(db, repositories={args.principal: {'fixture'}}, policy=policy,
            delegation=None, keys=keys, owners={'owner'}, controllers={'controller'}, controller='controller',
            sign=lambda msg: ed25519_sign(private['controller'], msg), release='offline-fixture', fixture_grant=grant, attempt=attempt)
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
