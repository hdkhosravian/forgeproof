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
        self.path = Path(os.path.realpath(self.temp.name)) / 'controller.sock'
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


class FixtureCliTest(unittest.TestCase):
    def setUp(self):
        import subprocess
        import sys
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(os.path.realpath(self.temp.name)) / 'controller.sock'
        self.db = Path(os.path.realpath(self.temp.name)) / 'state.db'
        self.process = subprocess.Popen([sys.executable, '-m', 'forgeproof.transport.fixture_server',
            '--socket', str(self.path), '--db', str(self.db)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(self.process.stdout.readline().strip(), 'READY')

    def tearDown(self):
        self.process.terminate()
        self.process.communicate(timeout=5)
        self.temp.cleanup()

    def cli(self, *args):
        import json
        import subprocess
        import sys
        result = subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.path),
                                 *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        return result.returncode, json.loads(result.stdout) if result.stdout else None

    def test_submit_replay_and_stale_client(self):
        import json
        import sqlite3
        request = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'],
                   'criteria': ['successor'], 'route': 'fake'}
        arguments = ('submit', '--intent', 'intent-1', '--request-json', json.dumps(request))
        code, first = self.cli(*arguments)
        self.assertEqual(code, 0)
        self.assertTrue(first['ok'])
        self.assertEqual(self.cli(*arguments), (0, first))
        task = first['result']['task']
        code, replay = self.cli('replay', '--task', task, '--cursor', '0')
        self.assertEqual(code, 0)
        self.assertTrue(replay['ok'])
        self.assertTrue(replay['result']['events'])
        self.assertEqual(self.cli('--version', '0', 'submit', '--intent', 'stale-new', '--request-json', json.dumps(request))[0], 2)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0], 1)

    def test_denied_peer_process_has_no_admission(self):
        import json
        import sqlite3
        import subprocess
        import sys
        self.process.terminate()
        self.process.communicate(timeout=5)
        self.process = subprocess.Popen([sys.executable, '-m', 'forgeproof.transport.fixture_server',
            '--socket', str(self.path), '--db', str(self.db), '--peer-uid', str(os.geteuid() + 1)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(self.process.stdout.readline().strip(), 'READY')
        request = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'],
                   'criteria': ['successor'], 'route': 'fake'}
        code, result = self.cli('submit', '--intent', 'unauthorized', '--request-json', json.dumps(request))
        self.assertEqual(code, 2)
        self.assertTrue(result is None or result['ok'] is False)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0], 0)

    def test_stdin_action_replays_once_and_cancel_is_scoped(self):
        import json
        import subprocess
        import sys
        request = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'],
                   'criteria': ['successor'], 'route': 'fake'}
        _, submitted = self.cli('submit', '--intent', 'session-action', '--request-json', json.dumps(request))
        task = submitted['result']['task']
        def action(kind, params):
            cmd = [sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.path), 'action', '--action', kind]
            result = subprocess.run(cmd, input=json.dumps(params).encode(), stdout=subprocess.PIPE, check=False)
            return result.returncode, json.loads(result.stdout)
        steer = {'task': task, 'intent': 'steer-1', 'expected_version': 0, 'text': 'line one\nline two'}
        code, first = action('steer', steer)
        self.assertEqual(code, 0)
        self.assertEqual(action('steer', steer), (0, first))
        cancel = {'task': task, 'intent': 'cancel-1', 'expected_version': 1}
        self.assertEqual(action('cancel', cancel)[0], 0)
        code, snapshot = self.cli('status', '--task', task)
        self.assertEqual(code, 0)
        state = snapshot['result']['record']['body']
        self.assertEqual(state['history'][0]['text'], 'line one\nline two')
        self.assertEqual(state['lifecycle']['status'], 'canceled')
        self.assertEqual(snapshot['result']['version'], 2)

    def test_pause_action_malformed_json_and_fetch_key_validation(self):
        import json
        import subprocess
        import sys
        request = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'],
                   'criteria': ['successor'], 'route': 'fake'}
        _, submitted = self.cli('submit', '--intent', 'pause-task', '--request-json', json.dumps(request))
        task = submitted['result']['task']
        pause = {'task': task, 'intent': 'pause-1', 'expected_version': 0}
        cmd = [sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.path), 'action', '--action', 'pause']
        paused = subprocess.run(cmd, input=json.dumps(pause).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(paused.returncode, 0)
        self.assertTrue(json.loads(paused.stdout)['ok'])
        _, snapshot = self.cli('status', '--task', task)
        self.assertEqual(snapshot['result']['record']['body']['lifecycle']['status'], 'paused')
        bad_json = subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.path),
                                   'submit', '--intent', 'bad', '--request-json', '{"a":1,"a":2}'],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(bad_json.returncode, 2)
        self.assertNotIn(b'Traceback', bad_json.stderr)
        bad_key = subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.path / 'unused.sock'),
                                  'fetch', '--task', task, '--recipient', 'alice',
                                  '--builder-id', 'builder', '--builder-key', 'not-hex',
                                  '--excluded-key', '00' * 32],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(bad_key.returncode, 2)
        self.assertIn(b'invalid fixture request', bad_key.stderr)
