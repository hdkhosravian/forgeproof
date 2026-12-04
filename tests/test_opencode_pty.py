"""Opt-in stock OpenCode PTY test; does not use provider credentials."""
import hashlib
import json
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = os.environ.get('FORGEPROOF_OPENCODE_BINARY')
PIN = json.loads((ROOT / 'plugin/forgeproof/opencode-pin.json').read_text())


@unittest.skipUnless(BINARY, 'set FORGEPROOF_OPENCODE_BINARY to pinned Linux x64 binary')
class OpenCodePtyTest(unittest.TestCase):
    def test_pinned_plugin_and_service_disconnect(self):
        binary = Path(BINARY).resolve()
        self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), PIN['linux_x64_binary_sha256'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / 'config'
            config.mkdir(mode=0o700)
            project = root / 'project'
            project.mkdir()
            socket_dir = root / 'socket'
            socket_dir.mkdir(mode=0o700)
            sock = socket_dir / 'controller.sock'
            shutil.copy(ROOT / 'plugin/forgeproof/tui.tsx', config / 'forgeproof.tsx')
            for module in ('intent', 'controller', 'flows'):
                shutil.copy(ROOT / f'plugin/forgeproof/{module}.mjs', config / f'{module}.mjs')
            (config / 'tui.json').write_text(json.dumps({'plugin': [[str(config / 'forgeproof.tsx'), {'socket': str(sock)}]]}))
            env = {'PATH': os.environ['PATH'], 'HOME': str(root), 'XDG_CONFIG_HOME': str(root / 'xdg-config'),
                   'XDG_DATA_HOME': str(root / 'xdg-data'), 'XDG_STATE_HOME': str(root / 'xdg-state'),
                   'XDG_CACHE_HOME': str(root / 'xdg-cache'), 'OPENCODE_CONFIG_DIR': str(config),
                   'PYTHONPATH': str(ROOT), 'TERM': 'xterm-256color', 'LANG': 'C.UTF-8'}
            server = subprocess.Popen([os.environ.get('PYTHON', 'python3.12'), '-m', 'forgeproof.transport.fixture_server',
                '--socket', str(sock), '--db', str(root / 'state.db')], env=env, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            self.assertEqual(server.stdout.readline().strip(), 'READY')
            master, slave = pty.openpty()
            import fcntl, termios
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
            process = subprocess.Popen([str(binary), str(project)], env=env, stdin=slave, stdout=slave, stderr=slave,
                                       start_new_session=True)
            os.close(slave)
            transcript = bytearray()
            def wait_for(needle, timeout=50):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], min(0.5, max(0, deadline - time.monotonic())))
                    if ready:
                        try:
                            data = os.read(master, 65536)
                        except OSError:
                            break
                        transcript.extend(data)
                        if needle in transcript:
                            return True
                    if process.poll() is not None:
                        break
                return False
            try:
                self.assertTrue(wait_for(b'socket available'),
                                'plugin availability did not appear; tail=' + repr(bytes(transcript[-3000:])))
                self.assertIn(b'Forgeproof:', transcript)
                transcript.clear()
                server.terminate()
                server.communicate(timeout=5)
                self.assertTrue(wait_for(b'disconnected', 12),
                                'plugin did not show disconnection; tail=' + repr(bytes(transcript[-3000:])))
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.communicate(timeout=5)
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                os.close(master)
