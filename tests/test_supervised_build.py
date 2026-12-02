"""Observed fixture worker lifecycle and sealed output controls."""
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from forgeproof.build.fixture import BASE, BuildFailure, observe_fixture_environment
from forgeproof.build.supervised import start_fixture_build

ROOT = Path(__file__).resolve().parents[1]


class SupervisedBuildTest(unittest.TestCase):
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

    def start(self, **kwargs):
        return start_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                   expected_environment=self.environment, output_parent=self.root, **kwargs)

    def test_worker_must_finish_before_result(self):
        session = self.start(hold=True)
        try:
            session.wait_for_barrier()
            with self.assertRaisesRegex(BuildFailure, "still running"):
                session.result()
            session.release()
            self.assertEqual(session.wait(), 0)
            result = session.result()
            self.assertTrue(result.artifact.is_file())
            self.assertEqual(result.environment, self.environment)
            self.assertEqual(result.recipe, "fixture-copy-v1")
        finally:
            session.close()

    def test_failed_worker_has_no_success_result(self):
        bad = replace(self.environment, interpreter_sha256="0" * 64)
        session = start_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                      expected_environment=bad, output_parent=self.root)
        try:
            self.assertNotEqual(session.wait(), 0)
            with self.assertRaises(BuildFailure):
                session.result()
        finally:
            session.close()
