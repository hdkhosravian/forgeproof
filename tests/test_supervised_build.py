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

    def test_capture_requires_stopped_writer_and_seals_exact_bytes(self):
        import hashlib
        from forgeproof.build.supervised import capture_fixture_build
        from forgeproof.storage.blobs import BlobStore

        store = BlobStore(self.root / "store")
        session = self.start(hold=True)
        try:
            session.wait_for_barrier()
            with self.assertRaisesRegex(BuildFailure, "still running"):
                capture_fixture_build(session, store)
            self.assertEqual(list(store.blobs.iterdir()), [])
            session.release()
            self.assertEqual(session.wait(), 0)
            result = session.result()
            expected = result.artifact.read_bytes()
            observation = capture_fixture_build(session, store)
            self.assertEqual(observation.sealed_blob, hashlib.sha256(expected).hexdigest())
            self.assertEqual(store.read(observation.sealed_blob), expected)
            self.assertEqual((observation.artifact_path, observation.artifact_mode, observation.artifact_length),
                             ("next_integer.py", "100644", len(expected)))
            self.assertEqual(observation.patch_digest, hashlib.sha256(self.patch).hexdigest())
            self.assertEqual(observation.base, BASE)
            self.assertEqual(observation.recipe, "fixture-copy-v1")
            self.assertEqual(observation.environment, self.environment)
            self.assertEqual(observation.invocation[1:3], ("-I", "-S"))
            self.assertEqual({name for name, _ in observation.code_digests},
                             {"forgeproof/__init__.py", "forgeproof/build/__init__.py",
                              "forgeproof/build/fixture_worker.py", "forgeproof/build/fixture.py",
                              "forgeproof/build/patch.py", "forgeproof/build/tree.py"})
            from dataclasses import asdict
            from forgeproof.core.canonical import canonical_json
            self.assertEqual(observation.environment_digest,
                             hashlib.sha256(canonical_json(asdict(self.environment))).hexdigest())
            self.assertEqual(observation.job_digest, hashlib.sha256(canonical_json(session.job)).hexdigest())
            self.assertEqual(len(observation.materials_digest), 64)
            self.assertEqual(capture_fixture_build(session, store), observation)
            self.assertEqual(len(list(store.blobs.iterdir())), 1)
        finally:
            session.close()

    def test_tampered_output_never_seals(self):
        from forgeproof.build.supervised import capture_fixture_build
        from forgeproof.storage.blobs import BlobStore

        for index, variant in enumerate(("changed", "extra-executable", "symlink", "hardlink", "mode", "missing")):
            with self.subTest(variant=variant):
                store = BlobStore(self.root / f"store-{index}")
                session = self.start()
                try:
                    self.assertEqual(session.wait(), 0)
                    result = session.result()
                    if variant == "changed":
                        original = result.artifact.read_bytes()
                        result.artifact.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                    elif variant == "extra-executable":
                        extra = result.artifact.parent / "extra"
                        extra.write_bytes(b"#!/bin/sh\n")
                        extra.chmod(0o755)
                    elif variant == "symlink":
                        result.artifact.unlink()
                        result.artifact.symlink_to(ROOT / "fixtures/reference/README.md")
                    elif variant == "hardlink":
                        import os
                        external = self.root / f"external-{index}"
                        external.write_bytes(result.artifact.read_bytes())
                        result.artifact.unlink()
                        os.link(external, result.artifact)
                    elif variant == "mode":
                        result.artifact.chmod(0o755)
                    else:
                        result.artifact.unlink()
                    with self.assertRaises(BuildFailure):
                        capture_fixture_build(session, store)
                    self.assertEqual(list(store.blobs.iterdir()), [])
                finally:
                    session.close()

    def test_rejects_string_path_collections(self):
        with self.assertRaises(ValueError):
            start_fixture_build(self.repo, BASE, self.patch, allowed_paths="next_integer.py",
                                expected_environment=self.environment, output_parent=self.root)
        with self.assertRaises(ValueError):
            start_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                protected_paths="README.md",
                                expected_environment=self.environment, output_parent=self.root)
