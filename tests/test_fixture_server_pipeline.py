"""The installed fixture server with --pipeline takes a submit through build and verify to a published packet."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUEST = {'repository': 'fixture', 'text': 'repair', 'scope': ['next_integer.py'],
           'criteria': ['successor'], 'route': 'fake'}


class FixtureServerPipelineTest(unittest.TestCase):
    def test_submit_reaches_published_packet(self):
        with tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir())) as raw:
            root = Path(raw)
            os.chmod(root, 0o700)
            sock = root / 'controller.sock'
            server = subprocess.Popen(
                [sys.executable, '-m', 'forgeproof.transport.fixture_server', '--socket', str(sock), '--db',
                 str(root / 'state.db'), '--fake-attempt', '--fixture-store', str(root / 'store'), '--pipeline'],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertEqual(server.stdout.readline().strip(), 'READY')
                done = subprocess.run(
                    [sys.executable, '-m', 'forgeproof.transport.cli', '--socket', str(sock), '--timeout', '120',
                     'submit', '--intent', 'intent-1', '--request-json', json.dumps(REQUEST)],
                    cwd=ROOT, capture_output=True, text=True, timeout=150)
                self.assertEqual(done.returncode, 0, done.stderr)
                result = json.loads(done.stdout)['result']
                self.assertEqual(result['pipeline']['status'], 'PUBLISHED_FIXTURE')
            finally:
                server.terminate()
                server.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
