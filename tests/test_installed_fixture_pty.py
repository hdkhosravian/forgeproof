"""Opt-in isolated installation and launch test using the pinned OpenCode binary."""
import fcntl
import json
import os
import pty
import select
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

BINARY = os.environ.get('FORGEPROOF_OPENCODE_BINARY')


@unittest.skipUnless(BINARY, 'set FORGEPROOF_OPENCODE_BINARY to pinned Linux x64 binary')
class InstalledFixturePtyTest(unittest.TestCase):
    def test_install_launch_peer_disconnect_and_rollback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / 'config'
            config.mkdir(mode=0o700)
            settings = {'theme': 'unrelated-theme', 'keybinds': {'leader': 'ctrl+x'}}
            (config / 'tui.json').write_text(json.dumps(settings))
            cmd = [sys.executable, '-m', 'forgeproof.ops.fixture_install', 'install',
                   '--config-dir', str(config), '--binary', BINARY]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['status'], 'installed-fixture')
            launcher = config / 'forgeproof-fixture/bin/forgeproof-fixture'
            data = config / 'forgeproof-fixture-data'
            supplied_env = dict(os.environ, OPENAI_API_KEY='dummy-do-not-send', FORGEPROOF_DUMMY_SECRET='dummy-secret')
            server = subprocess.Popen([str(launcher), 'serve', '--config-dir', str(config)], env=supplied_env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready = server.stdout.readline().strip()
            if ready != 'READY':
                self.fail('fixture server failed: ' + server.stderr.read())
            self.assertNotIn(b'dummy-secret', Path(f'/proc/{server.pid}/environ').read_bytes())
            self.assertEqual((data / 'run/controller.sock').stat().st_uid, os.geteuid())
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
            process = subprocess.Popen([str(launcher), 'launch', '--config-dir', str(config)], env=supplied_env,
                                       stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
            os.close(slave)
            transcript = bytearray()
            def wait_for(predicate, timeout=55):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    ready, _, _ = select.select([master], [], [], .2)
                    if ready:
                        try:
                            transcript.extend(os.read(master, 65536))
                        except OSError:
                            break
                    if process.poll() is not None:
                        break
                self.fail('installed fixture condition not met; output=' + repr(bytes(transcript[-2000:])))
            try:
                wait_for(lambda: b'Describe a fixture task' in transcript)
                self.assertNotIn(b'dummy-secret', Path(f'/proc/{process.pid}/environ').read_bytes())
                self.assertNotIn(b'dummy-do-not-send', Path(f'/proc/{process.pid}/environ').read_bytes())
                time.sleep(.3)
                os.write(master, b'installed fixture smoke\r')
                db_path = data / 'state/controller.db'
                def admitted():
                    with sqlite3.connect(db_path) as db:
                        return db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0] == 1
                wait_for(admitted, timeout=20)
                wait_for(lambda: b'Choose an action' in transcript, timeout=20)
                with sqlite3.connect(data / 'home/.local/share/opencode/opencode.db') as db:
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM message').fetchone()[0], 0)
                transcript.clear()
                server.terminate()
                server.communicate(timeout=5)
                wait_for(lambda: b'disconnected' in transcript, timeout=15)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                os.close(master)
                if server.poll() is None:
                    server.terminate()
                    server.communicate(timeout=5)
            updated = json.loads((config / 'tui.json').read_text())
            updated['keybinds']['unrelated'] = 'ctrl+y'
            (config / 'tui.json').write_text(json.dumps(updated))
            rollback = subprocess.run([str(launcher), 'rollback', '--config-dir', str(config)],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(rollback.returncode, 0, rollback.stderr)
            retained = json.loads((config / 'tui.json').read_text())
            self.assertEqual(retained['theme'], 'unrelated-theme')
            self.assertEqual(retained['keybinds']['unrelated'], 'ctrl+y')
            self.assertTrue((data / 'state/controller.db').exists())
