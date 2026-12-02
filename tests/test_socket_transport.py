"""Owner-scoped fixture transport rejects before controller effects."""
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from forgeproof.transport.unix import FixtureSocketServer, fixture_call


class Counter:
    def __init__(self):
        self.calls = []
    def submit(self, principal, intent, request):
        self.calls.append((principal, intent, request))
        return {'task': 'task-1'}


class SocketTransportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'controller.sock'
        self.counter = Counter()

    def tearDown(self):
        self.temp.cleanup()

    def exchange(self, request, allowed_uid=None):
        server = FixtureSocketServer(self.path, self.counter, principal='alice',
                                     allowed_uid=os.geteuid() if allowed_uid is None else allowed_uid)
        worker = threading.Thread(target=server.serve_once)
        worker.start()
        try:
            return fixture_call(self.path, request)
        finally:
            worker.join(timeout=5)
            server.close()
            self.assertFalse(worker.is_alive())

    def test_owner_peer_and_version_checked_before_dispatch(self):
        request = {'version': 1, 'op': 'submit', 'params': {'intent': 'one', 'request': {'text': 'fixture'}}}
        self.assertTrue(self.exchange(request)['ok'])
        self.assertEqual(self.counter.calls, [('alice', 'one', {'text': 'fixture'})])
        self.assertFalse(self.exchange({**request, 'version': 0})['ok'])
        self.assertFalse(self.exchange(request, allowed_uid=os.geteuid() + 1)['ok'])
        self.assertEqual(len(self.counter.calls), 1)

    def test_duplicate_keys_denied_and_insecure_directory_rejected(self):
        server = FixtureSocketServer(self.path, self.counter, principal='alice', allowed_uid=os.geteuid())
        worker = threading.Thread(target=server.serve_once)
        worker.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(self.path))
                client.sendall(b'{"version":1,"version":1,"op":"submit","params":{}}\n')
                self.assertIn(b'"ok":false', client.recv(1024))
        finally:
            worker.join(timeout=5)
            server.close()
        self.assertEqual(self.counter.calls, [])
        os.chmod(self.temp.name, 0o755)
        with self.assertRaises(ValueError):
            FixtureSocketServer(self.path, self.counter, principal='alice', allowed_uid=os.geteuid())
        os.chmod(self.temp.name, 0o700)
