"""Opt-in credential-free OpenCode home composer recovery acceptance."""
import fcntl
import hashlib
import json
import os
import pty
import select
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = os.environ.get('FORGEPROOF_OPENCODE_BINARY')
PIN = json.loads((ROOT / 'plugin/forgeproof/opencode-pin.json').read_text())


@unittest.skipUnless(BINARY, 'set FORGEPROOF_OPENCODE_BINARY to pinned Linux x64 binary')
class HomeComposerPtyTest(unittest.TestCase):
    def test_lost_ack_recovers_one_task_without_native_prompt(self):
        binary = Path(BINARY).resolve()
        self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), PIN['linux_x64_binary_sha256'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, project, state, sockets = (root / name for name in ('config', 'project', 'pending', 'sockets'))
            for directory in (config, project, state, sockets):
                directory.mkdir(mode=0o700)
            shutil.copy(ROOT / 'plugin/forgeproof/tui.tsx', config / 'forgeproof.tsx')
            shutil.copy(ROOT / 'plugin/forgeproof/intent.mjs', config / 'intent.mjs')
            real_socket, proxy_socket = sockets / 'controller.sock', sockets / 'proxy.sock'
            env = {'PATH': os.environ['PATH'], 'HOME': str(root), 'XDG_CONFIG_HOME': str(root / 'xdg-config'),
                   'XDG_DATA_HOME': str(root / 'xdg-data'), 'XDG_STATE_HOME': str(root / 'xdg-state'),
                   'XDG_CACHE_HOME': str(root / 'xdg-cache'), 'OPENCODE_CONFIG_DIR': str(config),
                   'PYTHONPATH': str(ROOT), 'TERM': 'xterm-256color', 'LANG': 'C.UTF-8'}
            server = subprocess.Popen([os.environ.get('PYTHON', 'python3.12'), '-m', 'forgeproof.transport.fixture_server',
                '--socket', str(real_socket), '--db', str(root / 'controller.db')], env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(server.stdout.readline().strip(), 'READY')
            proxy = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            proxy.bind(str(proxy_socket))
            os.chmod(proxy_socket, 0o600)
            proxy.listen(8)
            proxy.settimeout(0.2)
            stop_proxy = threading.Event()
            dropped = threading.Event()
            def drop_first_ack():
                while not stop_proxy.is_set():
                    try:
                        connection, _ = proxy.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    with connection:
                        connection.settimeout(1)
                        try:
                            request = b''
                            while b'\n' not in request:
                                piece = connection.recv(65536)
                                if not piece:
                                    break
                                request += piece
                            if not request:
                                continue
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                                upstream.settimeout(3)
                                upstream.connect(str(real_socket))
                                upstream.sendall(request)
                                response = b''
                                while b'\n' not in response:
                                    part = upstream.recv(65536)
                                    if not part:
                                        break
                                    response += part
                            if response and not dropped.is_set():
                                dropped.set()
                            elif response:
                                connection.sendall(response)
                        except OSError:
                            continue
            thread = threading.Thread(target=drop_first_ack, daemon=True)
            thread.start()
            def config_for(sock):
                options = {'socket': str(sock), 'stateDir': str(state), 'python': str(Path(os.sys.executable).resolve()),
                           'pythonpath': str(ROOT)}
                (config / 'tui.json').write_text(json.dumps({'plugin': [[str(config / 'forgeproof.tsx'), options]]}))
            def start_tui():
                master, slave = pty.openpty()
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 120, 0, 0))
                process = subprocess.Popen([str(binary), str(project)], env=env, stdin=slave, stdout=slave,
                                           stderr=slave, start_new_session=True)
                os.close(slave)
                return process, master
            def stop_tui(process, master):
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                os.close(master)
            def wait_for(process, master, predicate, timeout=55):
                output = bytearray()
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if predicate(output):
                        return bytes(output)
                    ready, _, _ = select.select([master], [], [], .2)
                    if ready:
                        try:
                            output.extend(os.read(master, 65536))
                        except OSError:
                            break
                    if process.poll() is not None:
                        break
                self.fail('PTY condition not reached; output tail=' + repr(bytes(output[-2000:])))
            processes = []
            try:
                config_for(proxy_socket)
                process, master = start_tui()
                processes.append((process, master))
                wait_for(process, master, lambda output: b'Describe a fixture task' in output)
                time.sleep(0.3)
                os.write(master, b'an unseen fixture task\r\r')
                wait_for(process, master, lambda output: dropped.is_set() and (state / 'pending.json').exists())
                pending = json.loads((state / 'pending.json').read_text())
                with sqlite3.connect(root / 'controller.db') as db:
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0], 1)
                stop_tui(process, master)
                processes.pop()
                config_for(real_socket)
                process, master = start_tui()
                processes.append((process, master))
                wait_for(process, master, lambda output: not (state / 'pending.json').exists() and
                         bool(list(state.glob('ack-*.json'))))
                wait_for(process, master, lambda output: b'Choose an action' in output, timeout=20)
                ack = json.loads(next(state.glob('ack-*.json')).read_text())
                self.assertEqual((ack['intent'], ack['session']), (pending['intent'], pending['session']))
                with sqlite3.connect(root / 'controller.db') as db:
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0], 1)
                # Bracketed multiline paste is text, not an attachment or native prompt.
                time.sleep(0.3)
                os.write(master, b"\x1b[200~/steer first line\nsecond line\x1b[201~\r\r")
                def version_of(task):
                    with sqlite3.connect(root / 'controller.db') as db:
                        row = db.execute('SELECT version FROM states WHERE entity=?', (task,)).fetchone()
                        return row[0] if row else -1
                wait_for(process, master, lambda output: version_of(ack['task']) == 1, timeout=15)
                with sqlite3.connect(root / 'controller.db') as db:
                    raw = db.execute('SELECT r.canonical FROM states s JOIN records r ON r.digest=s.record_digest WHERE s.entity=?', (ack['task'],)).fetchone()[0]
                    self.assertEqual(json.loads(raw)['body']['history'][0]['text'], 'first line\nsecond line')
                wait_for(process, master, lambda output: len(list(state.glob('action-done-*.json'))) >= 1, timeout=10)
                time.sleep(0.4)
                os.write(master, b'/new a second task\r')
                wait_for(process, master, lambda output: len(list(state.glob('ack-*.json'))) == 2, timeout=20)
                wait_for(process, master, lambda output: b'Choose an action' in output, timeout=20)
                second = next(json.loads(path.read_text()) for path in state.glob('ack-*.json') if json.loads(path.read_text())['task'] != ack['task'])
                time.sleep(0.3)
                os.write(master, b'/cancel\r')
                wait_for(process, master, lambda output: version_of(second['task']) == 1, timeout=15)
                self.assertEqual(version_of(ack['task']), 1)
                with sqlite3.connect(root / 'controller.db') as db:
                    raw = db.execute('SELECT r.canonical FROM states s JOIN records r ON r.digest=s.record_digest WHERE s.entity=?', (second['task'],)).fetchone()[0]
                    self.assertEqual(json.loads(raw)['body']['lifecycle']['status'], 'canceled')
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM submissions').fetchone()[0], 2)
                wait_for(process, master, lambda output: len(list(state.glob('action-done-*.json'))) >= 2, timeout=10)
                time.sleep(0.4)
                os.write(master, b'\x1b[200~\x00\x1b[201~')
                wait_for(process, master, lambda output: b'attachment' in output, timeout=10)
                os.write(master, b'/attach forbidden.png\r')
                time.sleep(0.3)
                self.assertEqual(version_of(second['task']), 1)
                with sqlite3.connect(root / 'xdg-data/opencode/opencode.db') as db:
                    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    self.assertIn('message', tables)
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM message').fetchone()[0], 0)
            finally:
                for process, master in processes:
                    stop_tui(process, master)
                stop_proxy.set()
                proxy.close()
                thread.join(timeout=3)
                if server.poll() is None:
                    server.terminate()
                server.communicate(timeout=5)
