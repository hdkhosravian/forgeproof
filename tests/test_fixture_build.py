"""Controlled fixture recipe and stale-output negatives."""
import hashlib
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from forgeproof.build.fixture import BASE, BuildFailure, observe_fixture_environment, run_fixture_build
from forgeproof.build.patch import PatchRejected

ROOT = Path(__file__).resolve().parents[1]


class FixtureBuildTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main",
                        str(ROOT / "fixtures/reference/base.bundle"), str(self.repo)], check=True)
        self.patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        self.environment = observe_fixture_environment()

    def tearDown(self):
        self.temp.cleanup()

    def build(self, **kwargs):
        return run_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                 expected_environment=self.environment, output_parent=self.root, **kwargs)

    def test_fresh_output_matches_exact_patched_source(self):
        result = self.build()
        base = subprocess.check_output(["git", "-C", str(self.repo), "show", BASE + ":next_integer.py"])
        expected = base.replace(b"Print the integer following the supplied integer.", b"Print a successor for the supplied integer.")
        self.assertEqual(result.artifact.read_bytes(), expected)
        self.assertEqual(result.artifact.stat().st_mode & 0o777, 0o644)
        self.assertEqual(result.artifact_sha256, hashlib.sha256(expected).hexdigest())
        self.assertEqual(result.patch_digest, hashlib.sha256(self.patch).hexdigest())
        self.assertEqual(result.environment, self.environment)
        self.assertEqual(result.recipe, "fixture-copy-v1")
        second = self.build()
        self.assertNotEqual(second.root, result.root)
        self.assertEqual(second.artifact.read_bytes(), expected)

    def test_missing_output_does_not_use_stale_sibling(self):
        stale = self.root / "stale"
        stale.mkdir()
        (stale / "next_integer.py").write_bytes(b"old output")
        before = set(self.root.iterdir())
        with self.assertRaises(BuildFailure):
            self.build(recipe="fixture-empty-control-v1")
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertEqual((stale / "next_integer.py").read_bytes(), b"old output")

    def test_wrong_environment_or_scope_fails_without_output(self):
        before = set(self.root.iterdir())
        with self.assertRaises(BuildFailure):
            run_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                              expected_environment=replace(self.environment, interpreter_sha256="0" * 64),
                              output_parent=self.root)
        with self.assertRaises(PatchRejected):
            run_fixture_build(self.repo, BASE, self.patch, allowed_paths={"other.py"},
                              expected_environment=self.environment, output_parent=self.root)
        self.assertEqual(set(self.root.iterdir()), before)
