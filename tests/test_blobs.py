"""Blob identity, incomplete staging and verified-read controls."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from forgeproof.storage.blobs import BlobIntegrityError, BlobStore, StagedBlob


class BlobTest(unittest.TestCase):
    def test_stage_seal_read_and_deduplicate(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            data = b"fixture blob\x00data"
            expected = hashlib.sha256(data).hexdigest()
            first = store.stage(data)
            self.assertEqual((first.digest, first.length), (expected, len(data)))
            with self.assertRaises(FileNotFoundError):
                store.read(expected)
            self.assertEqual(store.seal(first), expected)
            self.assertEqual(store.read(expected), data)
            self.assertEqual(store.seal(first), expected)
            self.assertEqual(store.seal(store.stage(data)), expected)
            self.assertEqual(len(list(store.blobs.iterdir())), 1)

    def test_corruption_and_bad_inputs_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            staged = store.stage(b"correct")
            path = store.staging / staged.token
            os.chmod(path, 0o600)
            path.write_bytes(b"corrupt")
            with self.assertRaises(BlobIntegrityError):
                store.seal(staged)
            with self.assertRaises(FileNotFoundError):
                store.read(staged.digest)
            with self.assertRaises(ValueError):
                store.seal(StagedBlob("../unsafe", staged.digest, staged.length))
            with self.assertRaises(ValueError):
                store.read("../unsafe")
            digest = store.seal(store.stage(b"sealed"))
            os.chmod(store.blobs / digest, 0o600)
            (store.blobs / digest).write_bytes(b"changed")
            with self.assertRaises(BlobIntegrityError):
                store.read(digest)
            with self.assertRaises(BlobIntegrityError):
                store.seal(store.stage(b"sealed"))

    def test_symlink_and_missing_blob_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            digest = hashlib.sha256(b"secret").hexdigest()
            with self.assertRaises(FileNotFoundError):
                store.read(digest)
            target = Path(temp) / "outside"
            target.write_bytes(b"secret")
            (store.blobs / digest).symlink_to(target)
            with self.assertRaises(OSError):
                store.read(digest)

    def test_kill_before_and_after_seal(self):
        import select
        import subprocess
        import sys

        program = r'''
import sys
from forgeproof.storage.blobs import BlobStore
store = BlobStore(sys.argv[1])
item = store.stage(b"kill-test-blob")
if sys.argv[2] == "after":
    store.seal(item)
print(item.digest, flush=True)
sys.stdin.read(1)
'''
        expected = hashlib.sha256(b"kill-test-blob").hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            for point in ("before", "after"):
                with self.subTest(point=point):
                    root = Path(temp) / point
                    process = subprocess.Popen([sys.executable, "-u", "-c", program, str(root), point],
                                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                               stderr=subprocess.PIPE, text=True)
                    try:
                        ready, _, _ = select.select([process.stdout], [], [], 10)
                        self.assertTrue(ready, "child did not reach the barrier")
                        self.assertEqual(process.stdout.readline().strip(), expected)
                        process.kill()
                        self.assertEqual(process.wait(timeout=10), -9)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=10)
                        process.stdin.close()
                        process.stdout.close()
                        process.stderr.close()
                    store = BlobStore(root)
                    if point == "before":
                        with self.assertRaises(FileNotFoundError):
                            store.read(expected)
                        self.assertEqual(len(list(store.staging.iterdir())), 1)
                    else:
                        self.assertEqual(store.read(expected), b"kill-test-blob")
                        self.assertEqual(list(store.staging.iterdir()), [])
