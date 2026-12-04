"""Crash-aware fixture intent storage uses an independently observed file system."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RealTemp(tempfile.TemporaryDirectory):
    """Temporary directory returned by realpath: the plugin rejects symlinked state paths (macOS /var)."""

    def __enter__(self):
        return os.path.realpath(super().__enter__())


MODULE = (ROOT / 'plugin/forgeproof/intent.mjs').as_uri()


class DurableIntentTest(unittest.TestCase):
    def test_persist_recover_finish_and_reject_replacement(self):
        with RealTemp() as root:
            script = '''
const { persistPending, readPending, finishPending } = await import(process.argv[1]);
const dir = process.argv[2];
const first = await persistPending(dir, "session-1", "fixture request");
let rejected = false;
try { await persistPending(dir, "session-2", "different"); } catch { rejected = true; }
const recovered = await readPending(dir);
if (!rejected || JSON.stringify(first) !== JSON.stringify(recovered)) process.exit(2);
const { link } = await import("node:fs/promises");
await link(`${dir}/pending.json`, `${dir}/completed-${recovered.intent}.json`); // Simulate interruption after the durable link.
await finishPending(dir, recovered.intent, "a".repeat(32));
if (await readPending(dir) !== null) process.exit(3);
process.stdout.write(JSON.stringify(first));
'''
            result = subprocess.run(['node', '--input-type=module', '-e', script, MODULE, root],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            record = json.loads(result.stdout)
            self.assertEqual(record['request']['text'], 'fixture request')
            completed = list(Path(root).glob('completed-*.json'))
            self.assertEqual(len(completed), 1)
            self.assertEqual(json.loads(completed[0].read_text()), record)
            self.assertEqual(completed[0].stat().st_mode & 0o777, 0o600)

    def test_oversized_request_is_denied_without_pending_record(self):
        with RealTemp() as root:
            script = """
const { persistPending } = await import(process.argv[1]);
try { await persistPending(process.argv[2], 's', 'x'.repeat(70000)); process.exit(2); } catch { process.exit(0); }
"""
            subprocess.run(['node', '--input-type=module', '-e', script, MODULE, root], check=True)
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_insecure_directory_is_denied_without_a_record(self):
        with RealTemp() as root:
            os.chmod(root, 0o755)
            script = '''
const { persistPending } = await import(process.argv[1]);
try { await persistPending(process.argv[2], "s", "x"); process.exit(2); } catch { process.exit(0); }
'''
            try:
                subprocess.run(['node', '--input-type=module', '-e', script, MODULE, root], check=True)
                self.assertEqual(list(Path(root).iterdir()), [])
            finally:
                os.chmod(root, 0o700)

    def test_session_mapping_and_action_replay_are_separate(self):
        with RealTemp() as root:
            script = '''
const m = await import(process.argv[1]);
const root = process.argv[2];
const first = await m.persistPending(root, "session-a", "request a");
await m.finishPending(root, first.intent, "a".repeat(32));
const second = await m.persistPending(root, "session-b", "request b");
await m.finishPending(root, second.intent, "b".repeat(32));
if (await m.lookupSession(root, "session-a") !== "a".repeat(32)) process.exit(2);
if (await m.lookupSession(root, "session-b") !== "b".repeat(32)) process.exit(3);
const action = await m.persistAction(root, "session-a", "a".repeat(32), "steer", 1, "line one\\nline two");
let rejected = false;
try { await m.persistAction(root, "session-a", "a".repeat(32), "cancel", 1); } catch { rejected = true; }
if (!rejected || JSON.stringify(await m.readAction(root, "session-a")) !== JSON.stringify(action)) process.exit(4);
await m.finishAction(root, action);
if (await m.readAction(root, "session-a") !== null) process.exit(5);
try { await m.lookupSession(root, "foreign"); process.exit(6); } catch { }
'''
            subprocess.run(['node', '--input-type=module', '-e', script, MODULE, root], check=True)
            self.assertEqual(len(list(Path(root).glob('action-done-*.json'))), 1)

    def test_rejects_malformed_uuid_and_oversized_session(self):
        with RealTemp() as root:
            bad_pending = Path(root) / 'pending.json'
            bad_pending.write_text(json.dumps({
                'intent': '-' * 36, 'session': 's',
                'request': {'repository': 'fixture', 'text': 'x', 'scope': ['next_integer.py'],
                            'criteria': ['successor'], 'route': 'fake'},
            }))
            bad_pending.chmod(0o600)
            script = '''
const m = await import(process.argv[1]);
const root = process.argv[2];
let rejected = false;
try { await m.readPending(root); } catch { rejected = true; }
if (!rejected) process.exit(2);
let longRejected = false;
try { await m.persistPending(root, "s".repeat(513), "x"); } catch { longRejected = true; }
if (!longRejected) process.exit(3);
'''
            subprocess.run(['node', '--input-type=module', '-e', script, MODULE, root], check=True)
