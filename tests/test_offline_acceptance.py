"""T039 negative controls through fixture submission, build and delivery."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from fixture_packet_seed import keys, seed


class OfflineAcceptanceTest(unittest.TestCase):
    def test_substitution_scope_and_contradiction_produce_no_handoff(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(os.path.realpath(temporary))  # transport rejects symlinked dirs (macOS /var)
            sock = root / 'controller.sock'
            server = subprocess.Popen([sys.executable, '-m', 'forgeproof.transport.fixture_server',
                '--socket', str(sock), '--db', str(root / 'controller.db'), '--fixture-store',
                str(root / 'fixture-store'), '--fake-attempt'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertEqual(server.stdout.readline().strip(), 'READY')
                request = {'repository': 'fixture', 'text': 'unseen acceptance task', 'scope': ['next_integer.py'],
                           'criteria': ['successor'], 'route': 'fake'}
                submit = subprocess.run([sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(sock),
                    'submit', '--intent', 'negative-fixture', '--request-json', json.dumps(request)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
                task = json.loads(submit.stdout)['result']['task']
                seed(root, task, negatives=True)
                _, public = keys()
                fetch = [sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(sock), 'fetch',
                         '--task', task, '--recipient', 'fixture-owner', '--builder-id', 'builder',
                         '--builder-key', public['builder'].hex()]
                for name in ('owner', 'controller', 'verifier'):
                    fetch.extend(['--excluded-key', public[name].hex()])
                denied = subprocess.run(fetch, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertNotEqual(denied.returncode, 0)
                self.assertNotIn(b'base_bundle', denied.stdout)
            finally:
                server.terminate()
                server.communicate(timeout=5)
