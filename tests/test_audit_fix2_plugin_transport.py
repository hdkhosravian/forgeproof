"""Second audit pass, T034-T039/T059/T097: typed controller errors, plugin flows without the OpenCode binary, peer identity."""
import json
import os
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from forgeproof.storage.sqlite import StateConflict
from forgeproof.transport import unix
from forgeproof.transport.unix import FixtureSocketServer, fixture_call

ROOT = Path(__file__).resolve().parents[1]
REQUEST = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'], 'criteria': ['successor'], 'route': 'fake'}


class RealTemp(tempfile.TemporaryDirectory):
    """The transport and plugin reject symlinked directories, so use the resolved path (macOS /var)."""

    def __enter__(self):
        return os.path.realpath(super().__enter__())


class FakeConnection:
    def __init__(self, raw):
        self.raw, self.asked = raw, None

    def getsockopt(self, level, option, size):
        self.asked = (level, option, size)
        return self.raw


class PeerIdentityTest(unittest.TestCase):
    def test_linux_and_darwin_credential_structures_are_parsed_by_platform(self):
        linux = FakeConnection(struct.pack('iII', 4242, 501, 20))
        self.assertEqual(unix._peer_uid(linux, 'linux'), 501)
        self.assertEqual(linux.asked[:2], (socket.SOL_SOCKET, getattr(socket, 'SO_PEERCRED', 17)))
        xucred = struct.pack('IIh2x16I', 0, 502, 1, *([20] + [0] * 15))
        self.assertEqual(len(xucred), unix._XUCRED_SIZE)
        darwin = FakeConnection(xucred)
        self.assertEqual(unix._peer_uid(darwin, 'darwin'), 502)
        self.assertEqual(darwin.asked, (0, 1, 76))

    def test_unrecognized_structure_or_platform_fails_closed(self):
        for raw in (struct.pack('IIh2x16I', 1, 502, 1, *([0] * 16)), b'\x00' * 8):
            with self.assertRaises((PermissionError, struct.error)):
                unix._peer_uid(FakeConnection(raw), 'darwin')
        for platform in ('win32', 'freebsd14', 'sunos5'):
            with self.assertRaises(PermissionError):
                unix._peer_uid(FakeConnection(b''), platform)

    def test_real_connection_reports_this_hosts_uid_on_both_ends(self):
        with RealTemp() as root:
            path = os.path.join(root, 's.sock')
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(path)
            accepted, _ = server.accept()
            try:
                self.assertEqual(unix._peer_uid(accepted), os.geteuid())
                self.assertEqual(unix._peer_uid(client), os.geteuid())
            finally:
                for end in (accepted, client, server):
                    end.close()


class Raising:
    """Controller double whose status call reports a fixed version."""

    def __init__(self, error, version=5):
        self.error, self.version = error, version

    def steer(self, principal, **params):
        raise self.error

    def status(self, principal, task):
        return {'version': self.version}


class ErrorCodeTest(unittest.TestCase):
    def exchange(self, controller, params, allowed_uid=None):
        with RealTemp() as root:
            server = FixtureSocketServer(os.path.join(root, 'c.sock'), controller, principal='alice',
                                         allowed_uid=os.geteuid() if allowed_uid is None else allowed_uid)
            worker = threading.Thread(target=server.serve_once)
            worker.start()
            try:
                return fixture_call(os.path.join(root, 'c.sock'), {'version': 1, 'op': 'steer', 'params': params})
            finally:
                worker.join(timeout=5)
                server.close()

    PARAMS = {'task': 't', 'intent': 'i', 'expected_version': 1, 'text': 'x'}

    def code(self, error, params=None, **kwargs):
        reply = self.exchange(Raising(error, **kwargs), self.PARAMS if params is None else params)
        self.assertEqual((reply['ok'], reply['error']), (False, 'request denied'))
        return reply['code']

    def test_every_failure_class_has_a_stable_code(self):
        self.assertEqual(self.code(StateConflict('stale or missing state')), 'STALE_VERSION')
        self.assertEqual(self.code(StateConflict('intent reused with changed transition'), version=1), 'CONFLICT')
        self.assertEqual(self.code(LookupError('task unavailable')), 'DENIED')
        self.assertEqual(self.code(PermissionError('no')), 'DENIED')
        self.assertEqual(self.code(ValueError('malformed')), 'INVALID')
        self.assertEqual(self.code(sqlite3.OperationalError('database is locked')), 'UNAVAILABLE')
        self.assertEqual(self.code(OSError('disk')), 'UNAVAILABLE')
        # Conflicts on operations without a version cannot be stale.
        self.assertEqual(self.code(StateConflict('x'), params={**self.PARAMS, 'expected_version': 'bad'}), 'CONFLICT')

    def test_unapproved_peer_is_denied_not_unavailable(self):
        reply = self.exchange(Raising(ValueError()), self.PARAMS, allowed_uid=os.geteuid() + 1)
        self.assertEqual((reply['ok'], reply['code']), (False, 'DENIED'))


class LiveFixtureTest(unittest.TestCase):
    """Real fixture-server process, real CLI, real node plugin flows (no OpenCode binary needed)."""

    def setUp(self):
        self.temp = RealTemp()
        self.root = Path(self.temp.__enter__())
        self.addCleanup(self.temp.cleanup)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        self.sock = self.root / 'controller.sock'
        self.server = subprocess.Popen([sys.executable, '-m', 'forgeproof.transport.fixture_server', '--socket', str(self.sock),
                                        '--db', str(self.root / 'state.db')], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       text=True, cwd=ROOT)
        self.addCleanup(self.stop)
        self.assertEqual(self.server.stdout.readline().strip(), 'READY')

    def stop(self):
        if self.server.poll() is None:
            self.server.terminate()
        self.server.communicate(timeout=5)

    def cli(self, *args, stdin=None):
        result = subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(self.sock), *args],
                                input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        return result.returncode, json.loads(result.stdout) if result.stdout else None

    def test_cli_error_documents_carry_typed_codes(self):
        _, submitted = self.cli('submit', '--intent', 'one', '--request-json', json.dumps(REQUEST))
        task = submitted['result']['task']
        action = lambda kind, **params: self.cli('action', '--action', kind, stdin=json.dumps(params).encode())
        self.assertEqual(action('steer', task=task, intent='s1', expected_version=0, text='a')[0], 0)
        code, stale = action('steer', task=task, intent='s2', expected_version=0, text='b')
        self.assertEqual((code, stale['code']), (2, 'STALE_VERSION'))
        self.assertEqual(action('steer', task=task, intent='s1', expected_version=0, text='a')[0], 0)  # idempotent replay still succeeds
        self.assertEqual(self.cli('status', '--task', 'f' * 32)[1]['code'], 'DENIED')
        self.assertEqual(action('cancel', task=task, intent='c1', expected_version=1)[0], 0)
        self.assertEqual(action('cancel', task=task, intent='c2', expected_version=2)[1]['code'], 'CONFLICT')
        self.assertEqual(action('cancel', task=task, intent='c3', expected_version=0)[1]['code'], 'STALE_VERSION')
        self.assertEqual(self.cli('--version', '0', 'status', '--task', task)[1]['code'], 'INVALID')
        self.assertEqual(self.cli('submit', '--intent', 'x', '--request-json', '{"a":1,"a":2}')[1]['code'], 'INVALID')
        self.stop()
        missing = self.cli('status', '--task', task)
        self.assertEqual((missing[0], missing[1]['code']), (2, 'UNAVAILABLE'))

    def test_plugin_flows_against_the_live_controller(self):
        env = {'PATH': os.environ['PATH'], 'HOME': str(self.root), 'FP_SOCKET': str(self.sock), 'FP_STATE': str(self.state),
               'FP_PYTHON': sys.executable, 'FP_PYTHONPATH': str(ROOT)}
        self.run_node('live controller', env)

    @staticmethod
    def run_node(pattern, env=None):
        result = subprocess.run(['node', '--test', f'--test-name-pattern={re.escape(pattern)}', str(ROOT / 'tests/plugin_flows.test.mjs')],
                                env={**os.environ, **(env or {})}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode != 0 or not re.search(r'^# pass 1$', result.stdout, re.M):
            raise AssertionError(result.stdout[-4000:])


class PluginFlowsTest(unittest.TestCase):
    """Each node test is its own case; they need only node and a temporary directory."""


def _node_case(name):
    def case(self):
        LiveFixtureTest.run_node(name)
    return case


for _number, _name in enumerate((
        'typed controller answers', 'home composer: intent is durable', 'home composer: lost acknowledgement',
        'home composer: a terminal rejection', 'composer text', 'session composer: steer and cancel',
        'a pending action survives', 'a stale or conflicting action', 'an action bound to a different task',
        'transcript: a fresh process', 'availability indicator'), 1):
    setattr(PluginFlowsTest, f'test_{_number:02d}_{re.sub(r"[^a-z]+", "_", _name.lower()).strip("_")}', _node_case(_name))


class PinAndInstallTest(unittest.TestCase):
    """T035/T059: the plugin pins OpenCode 1.19.6 and install refuses any other binary; read-only checks."""

    def test_pin_is_consistent_across_manifest_package_and_docs(self):
        pin = json.loads((ROOT / 'plugin/forgeproof/opencode-pin.json').read_text())
        package = json.loads((ROOT / 'plugin/forgeproof/package.json').read_text())
        self.assertEqual(pin['version'], '1.19.6')
        self.assertEqual(package['engines']['opencode'], pin['version'])
        self.assertEqual(package['exports'], {'./tui': './tui.tsx'})
        for key in ('linux_x64_archive_sha256', 'linux_x64_binary_sha256'):
            self.assertRegex(pin[key], r'^[0-9a-f]{64}$')
        doc = (ROOT / 'docs/fixture-opencode.md').read_text()
        for value in (pin['version'], pin['source_commit'], 'opencode-pin.json'):
            self.assertIn(value, doc)

    def test_install_refuses_a_binary_that_does_not_match_the_expected_checksum(self):
        from forgeproof.ops.install import DeploymentError, install_trusted_user_deployment
        with RealTemp() as root:
            binary = Path(root) / 'opencode'
            binary.write_bytes(b'not the pinned binary')
            with self.assertRaises(DeploymentError):
                install_trusted_user_deployment(
                    pin=None,
                    config_path=Path(root) / 'cfg.json', backup_path=Path(root) / 'bak.json', binary_path=binary,
                    expected_binary_sha256=json.loads((ROOT / 'plugin/forgeproof/opencode-pin.json').read_text())['linux_x64_binary_sha256'],
                    plugin_entrypoint=str(ROOT / 'plugin/forgeproof/tui.tsx'), socket_dir=Path(root) / 'sock')
            self.assertFalse((Path(root) / 'cfg.json').exists())


if __name__ == '__main__':
    unittest.main()
