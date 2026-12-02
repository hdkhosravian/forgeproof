"""Independent clean-tree reconstruction and exact subject binding."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgeproof.build.binding import reconstruct_fixture_build
from forgeproof.build.fixture import BASE, BuildFailure, observe_fixture_environment
from forgeproof.build.supervised import start_fixture_build
from forgeproof.storage.blobs import BlobStore

ROOT = Path(__file__).resolve().parents[1]


class BuildBindingTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main",
                        str(ROOT / "fixtures/reference/base.bundle"), str(self.repo)], check=True)
        self.patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        self.environment = observe_fixture_environment()
        self.store = BlobStore(self.root / "store")

    def tearDown(self):
        self.temp.cleanup()

    def start(self, patch):
        session = start_fixture_build(self.repo, BASE, patch, allowed_paths={"next_integer.py"},
                                      expected_environment=self.environment, output_parent=self.root)
        self.assertEqual(session.wait(), 0)
        return session

    def bind(self, session, patch):
        return reconstruct_fixture_build(session, self.store, repository=self.repo, commit=BASE, patch=patch,
                                         allowed_paths={"next_integer.py"}, expected_environment=self.environment)

    def test_exact_observed_product_matches_independent_tree(self):
        session = self.start(self.patch)
        try:
            bound = self.bind(session, self.patch)
            self.assertEqual(bound.observation.product_tree, bound.reconstruction.final_tree)
            self.assertEqual(bound.observation.patch_digest, bound.reconstruction.patch_digest)
            self.assertEqual(self.store.read(bound.observation.sealed_blob), session.result().artifact.read_bytes())
        finally:
            session.close()

    def test_tree_a_patch_cannot_bind_tree_b_artifact(self):
        other = self.patch.replace(b"Print a successor for the supplied integer.", b"Different candidate documentation.")
        session = self.start(other)
        try:
            with self.assertRaises(BuildFailure):
                self.bind(session, self.patch)
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()

    def test_mutated_job_and_artifact_are_rejected(self):
        session = self.start(self.patch)
        try:
            session.job["hold"] = True
            with self.assertRaises(BuildFailure):
                self.bind(session, self.patch)
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()
        session = self.start(self.patch)
        try:
            result = session.result()
            result.artifact.write_bytes(b"substituted")
            with self.assertRaises(BuildFailure):
                self.bind(session, self.patch)
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()
