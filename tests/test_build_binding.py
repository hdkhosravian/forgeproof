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

    def builder(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        owner = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return private, {"builder": public}, (owner,)

    def sign_build(self, session, patch, private, trust, excluded, sign=None):
        from forgeproof.build.binding import sign_fixture_build
        return sign_fixture_build(session, self.store, repository=self.repo, commit=BASE, patch=patch,
                                  allowed_paths={"next_integer.py"}, expected_environment=self.environment,
                                  signer="builder", sign=sign or private.sign, trusted_builders=trust,
                                  excluded_keys=excluded)

    def test_signed_build_record_binds_exact_subject_and_scope(self):
        import hashlib
        from dataclasses import replace
        from forgeproof.build.binding import verify_fixture_build_signature
        from forgeproof.core.canonical import canonical_json, parse_json
        from forgeproof.core.records import canonical_record

        private, trust, excluded = self.builder()
        session = self.start(self.patch)
        try:
            record = self.sign_build(session, self.patch, private, trust, excluded)
            envelope = verify_fixture_build_signature(record, trusted_builders=trust, excluded_keys=excluded)
            body = envelope["body"]
            self.assertEqual(body["patch"], hashlib.sha256(self.patch).hexdigest())
            self.assertEqual(body["tree"], session.result().tree)
            self.assertEqual(body["products"][0]["sha256"], session.result().artifact_sha256)
            self.assertEqual(body["products"][0]["sealed_blob"], body["products"][0]["sha256"])
            self.assertEqual(body["recipe"]["write_scope"], ["next_integer.py"])
            with self.assertRaises(ValueError):
                verify_fixture_build_signature(replace(record, signature=bytes(64)), trusted_builders=trust, excluded_keys=excluded)
            changed = parse_json(record.canonical)
            changed["body"]["products"][0]["sha256"] = "0" * 64
            canonical, digest = canonical_record(canonical_json(changed))
            with self.assertRaises(ValueError):
                verify_fixture_build_signature(replace(record, canonical=canonical, digest=digest),
                                               trusted_builders=trust, excluded_keys=excluded)
            from forgeproof.authority.policy import signing_bytes
            valid_but_inconsistent = private.sign(signing_bytes("build_record", changed))
            with self.assertRaises(ValueError):
                verify_fixture_build_signature(replace(record, canonical=canonical, digest=digest,
                                                       signature=valid_but_inconsistent),
                                               trusted_builders=trust, excluded_keys=excluded)
            with self.assertRaises(ValueError):
                verify_fixture_build_signature(record, trusted_builders={}, excluded_keys=excluded)
        finally:
            session.close()

    def test_substitution_and_untrusted_signer_do_not_sign(self):
        from forgeproof.build.binding import sign_fixture_build

        private, trust, excluded = self.builder()
        calls = []
        def sign(data):
            calls.append(data)
            return private.sign(data)
        other = self.patch.replace(b"Print a successor for the supplied integer.", b"Different candidate documentation.")
        session = self.start(other)
        try:
            with self.assertRaises(BuildFailure):
                self.sign_build(session, self.patch, private, trust, excluded, sign)
            self.assertEqual(calls, [])
            self.assertEqual(list(self.store.blobs.iterdir()), [])
            import base64
            session.job["patch"] = base64.b64encode(self.patch).decode("ascii")
            with self.assertRaises(BuildFailure):
                self.sign_build(session, self.patch, private, trust, excluded, sign)
            self.assertEqual(calls, [])
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()
        session = self.start(self.patch)
        try:
            with self.assertRaises(ValueError):
                sign_fixture_build(session, self.store, repository=self.repo, commit=BASE, patch=self.patch,
                                   allowed_paths={"next_integer.py"}, expected_environment=self.environment,
                                   signer="builder", sign=sign, trusted_builders=trust,
                                   excluded_keys=(trust["builder"],))
            self.assertEqual(calls, [])
            session.result().artifact.write_bytes(b"substituted")
            with self.assertRaises(BuildFailure):
                self.sign_build(session, self.patch, private, trust, excluded, sign)
            self.assertEqual(calls, [])
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()

    def test_equivalent_patch_encodings_get_distinct_digests(self):
        import hashlib
        from forgeproof.build.binding import verify_fixture_build_signature

        private, trust, excluded = self.builder()
        other = b"Fixture mail header\n\n" + self.patch
        first, second = self.start(self.patch), self.start(other)
        try:
            one = verify_fixture_build_signature(self.sign_build(first, self.patch, private, trust, excluded),
                                       trusted_builders=trust, excluded_keys=excluded)["body"]
            two = verify_fixture_build_signature(self.sign_build(second, other, private, trust, excluded),
                                       trusted_builders=trust, excluded_keys=excluded)["body"]
            self.assertEqual(one["tree"], two["tree"])
            self.assertEqual(one["products"][0]["sha256"], two["products"][0]["sha256"])
            self.assertEqual(one["patch"], hashlib.sha256(self.patch).hexdigest())
            self.assertEqual(two["patch"], hashlib.sha256(other).hexdigest())
            self.assertNotEqual(one["patch"], two["patch"])
        finally:
            first.close()
            second.close()

    def test_running_builder_cannot_be_signed(self):
        private, trust, excluded = self.builder()
        calls = []
        session = start_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                      expected_environment=self.environment, output_parent=self.root, hold=True)
        try:
            session.wait_for_barrier()
            with self.assertRaises(BuildFailure):
                self.sign_build(session, self.patch, private, trust, excluded,
                                lambda data: calls.append(data) or private.sign(data))
            self.assertEqual(calls, [])
            self.assertEqual(list(self.store.blobs.iterdir()), [])
        finally:
            session.close()

    def test_reconstruct_rejects_string_paths(self):
        from forgeproof.build.binding import reconstruct_fixture_build
        session = self.start(self.patch)
        try:
            with self.assertRaises(ValueError):
                reconstruct_fixture_build(session, self.store, repository=self.repo, commit=BASE,
                                          patch=self.patch, allowed_paths="next_integer.py",
                                          expected_environment=self.environment)
            with self.assertRaises(ValueError):
                reconstruct_fixture_build(session, self.store, repository=self.repo, commit=BASE,
                                          patch=self.patch, allowed_paths={"next_integer.py"},
                                          protected_paths="README.md",
                                          expected_environment=self.environment)
        finally:
            session.close()
