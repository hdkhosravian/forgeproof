"""Apply delivered patch bytes to a clean reconstructed Git index."""
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgeproof.build.patch import PatchRejected, _apply_patch, apply_and_check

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
        result = apply_and_check(self.repo, BASE, patch, allowed_paths={"next_integer.py"})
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


class AdversarialPatchTest(unittest.TestCase):
    def setUp(self):
        import os
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.env = {**os.environ, "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                    "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        self.git("init", "-q", "--object-format=sha1")
        (self.repo / "allowed.bin").write_bytes(b"\0original\xff")
        (self.repo / "allowed.txt").write_text("allowed\n", encoding="utf-8")
        (self.repo / "protected.txt").write_text("protected\n", encoding="utf-8")
        (self.repo / "allowed-exec").write_text("executable\n", encoding="utf-8")
        (self.repo / "allowed-exec").chmod(0o755)
        self.git("add", "--all")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip().decode()

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout

    def patch(self):
        self.git("add", "--all")
        return self.git("diff", "--cached", "--binary", "--full-index", "-M", "HEAD")

    def test_binary_patch_uses_exact_bytes(self):
        data = b"\x00updated\xff\x00data"
        (self.repo / "allowed.bin").write_bytes(data)
        patch = self.patch()
        self.assertIn(b"GIT binary patch", patch)
        before = self.git("diff", "--cached", "--binary", "HEAD")
        result = apply_and_check(self.repo, self.base, patch, allowed_paths={"allowed.bin"},
                                 protected_paths={"protected.txt"})
        self.assertEqual(result.changed_paths, ("allowed.bin",))
        expected_oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        self.assertEqual(next(entry.oid for entry in result.final_entries if entry.path == "allowed.bin"), expected_oid)
        self.assertEqual(result.patch_digest, hashlib.sha256(patch).hexdigest())
        self.assertEqual(self.git("diff", "--cached", "--binary", "HEAD"), before)

    def test_protected_delete_and_rename_source_are_rejected(self):
        (self.repo / "protected.txt").unlink()
        patch = self.patch()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"protected.txt"}, protected_paths={"protected.txt"})
        self.git("reset", "--hard", "-q", "HEAD")
        (self.repo / "protected.txt").rename(self.repo / "moved.txt")
        patch = self.patch()
        self.assertIn(b"rename from protected.txt", patch)
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"protected.txt", "moved.txt"},
                            protected_paths={"protected.txt"})

    def test_protected_rename_destination_and_mode_change_are_rejected(self):
        (self.repo / "allowed.txt").rename(self.repo / "Protected-New.txt")
        patch = self.patch()
        self.assertIn(b"rename to Protected-New.txt", patch)
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"allowed.txt", "Protected-New.txt"},
                            protected_paths={"protected-new.txt"}, case_sensitive=False)
        self.git("reset", "--hard", "-q", "HEAD")
        (self.repo / "allowed.txt").chmod(0o755)
        patch = self.patch()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"allowed.txt"})

    def test_unsafe_final_symlink_and_out_of_scope_change_are_rejected(self):
        (self.repo / "link").symlink_to("allowed.txt")
        patch = self.patch()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"link"})
        self.git("reset", "--hard", "-q", "HEAD")
        (self.repo / "allowed.txt").write_text("changed\n", encoding="utf-8")
        patch = self.patch()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"allowed.bin"})

    def test_executable_rename_cannot_hide_a_mode_change(self):
        (self.repo / "allowed-exec").rename(self.repo / "moved.txt")
        (self.repo / "moved.txt").chmod(0o644)
        patch = self.patch()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, patch, allowed_paths={"allowed-exec", "moved.txt"})

    def test_checked_capture_reconstructs_exact_approved_bytes(self):
        from forgeproof.build.patch import capture_checked_tree

        patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        fixture = Path(self.temp.name) / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main",
                        str(ROOT / "fixtures/reference/base.bundle"), str(fixture)], check=True)
        checked, contents = capture_checked_tree(fixture, BASE, patch, allowed_paths={"next_integer.py"})
        base = subprocess.check_output(["git", "-C", str(fixture), "show", BASE + ":next_integer.py"])
        expected = base.replace(b"Print the integer following the supplied integer.", b"Print a successor for the supplied integer.")
        self.assertEqual(contents, {"next_integer.py": ("100644", expected)})
        self.assertEqual(checked.changed_paths, ("next_integer.py",))
        with self.assertRaises(PatchRejected):
            capture_checked_tree(fixture, BASE, patch, allowed_paths={"other.py"})
