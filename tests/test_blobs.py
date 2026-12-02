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
