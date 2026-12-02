"""Apply delivered patch bytes to a clean reconstructed Git index."""
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgeproof.build.patch import PatchRejected, _apply_patch

ROOT = Path(__file__).resolve().parents[1]
BASE = "82f1f82aa01f327051c621e6bbb4ac0d36a72791"


class PatchTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "fixture.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main",
                        str(ROOT / "fixtures/reference/base.bundle"), str(self.repo)], check=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_public_patch_applies_to_clean_reconstructed_tree(self):
        patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        before_refs = subprocess.check_output(["git", "-C", str(self.repo), "show-ref"])
        result = _apply_patch(self.repo, BASE, patch)
        self.assertEqual(result.patch_digest, hashlib.sha256(patch).hexdigest())
        self.assertNotEqual(result.base_tree, result.final_tree)
        self.assertEqual(result.changed_paths, ("next_integer.py",))
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "show-ref"]), before_refs)
        self.assertFalse((self.repo / "next_integer.py").exists())

    def test_malformed_patch_fails_without_mutating_source(self):
        before_refs = subprocess.check_output(["git", "-C", str(self.repo), "show-ref"])
        with self.assertRaises(PatchRejected):
            _apply_patch(self.repo, BASE, b"not a git patch")
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.repo), "show-ref"]), before_refs)
