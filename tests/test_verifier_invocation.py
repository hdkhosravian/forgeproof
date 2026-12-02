"""Synthetic external driver invocation over sealed memory snapshots."""
import hashlib
import itertools
import os
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest import mock

from forgeproof.build.fixture import observe_fixture_environment
from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobIntegrityError, BlobStore
from forgeproof.verify.invoke import FixtureVerifier, VerificationUnavailable
from forgeproof.verify.obligations import FixtureObligation

DRIVER = b'''import subprocess, sys
result = subprocess.run([sys.executable, "-I", "-S", sys.argv[1]], capture_output=True, timeout=3)
ok = result.returncode == 0 and result.stdout == b"OK\\n"
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
'''


class VerifierInvocationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = BlobStore(self.root / "store")
        self.subject = self.store.seal(self.store.stage(b"print('OK')\n"))
        env = hashlib.sha256(canonical_json(asdict(observe_fixture_environment()))).hexdigest()
        self.obligation = FixtureObligation("task", "contract", "plan", "a" * 64, "criterion", "b" * 64,
                                            hashlib.sha256(DRIVER).hexdigest(), self.subject, env)
        counter = itertools.count(1)
        self.verifier = FixtureVerifier(self.store, token_source=lambda size: f"{next(counter):0{size * 2}x}")

    def tearDown(self):
        self.temp.cleanup()

    def test_external_driver_pass_fail_and_fresh_pairs(self):
        first = self.verifier.invoke(self.obligation, DRIVER)
        second = self.verifier.invoke(self.obligation, DRIVER)
        self.assertEqual((first.outcome, second.outcome), ("PASS", "PASS"))
        self.assertNotEqual(first.invocation, second.invocation)
        self.assertNotEqual(first.challenge, second.challenge)
        self.assertNotEqual(first.observation_digest, second.observation_digest)
        bad = self.store.seal(self.store.stage(b"print('NO')\n"))
        failed = self.verifier.invoke(replace(self.obligation, subject_digest=bad), DRIVER)
        self.assertEqual((failed.outcome, failed.reason), ("FAIL", "assertion"))
        self.assertEqual(failed.subject_digest, bad)
        self.assertEqual(failed.driver_digest, hashlib.sha256(DRIVER).hexdigest())

    def test_changed_named_blob_never_launches(self):
        marker = self.root / "executed"
        path = self.store.blobs / self.subject
        os.chmod(path, 0o600)
        path.write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
        with mock.patch.object(FixtureVerifier, "_run_driver", side_effect=AssertionError("unexpected launch")) as launch:
            with self.assertRaises(BlobIntegrityError):
                self.verifier.invoke(self.obligation, DRIVER)
            launch.assert_not_called()
        self.assertFalse(marker.exists())

    def test_snapshot_stays_sealed_when_backing_file_changes(self):
        marker = self.root / "executed"
        path = self.store.blobs / self.subject
        original_run = self.verifier._run_driver
        def swap(driver_path, subject_path, invocation, challenge, timeout):
            with self.assertRaises(OSError):
                fd = os.open(subject_path, os.O_WRONLY)
                try:
                    os.write(fd, b"x")
                finally:
                    os.close(fd)
            os.chmod(path, 0o600)
            path.write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
            return original_run(driver_path, subject_path, invocation, challenge, timeout)
        with mock.patch.object(self.verifier, "_run_driver", side_effect=swap):
            observed = self.verifier.invoke(self.obligation, DRIVER)
        self.assertEqual(observed.outcome, "PASS")
        self.assertFalse(marker.exists())
        with self.assertRaises(BlobIntegrityError):
            self.store.read(self.subject)

    def test_wrong_driver_or_environment_never_launches(self):
        with mock.patch.object(FixtureVerifier, "_run_driver", side_effect=AssertionError("unexpected launch")) as launch:
            with self.assertRaises(ValueError):
                self.verifier.invoke(self.obligation, DRIVER + b"# changed\n")
            with self.assertRaises(ValueError):
                self.verifier.invoke(replace(self.obligation, environment_digest="0" * 64), DRIVER)
            launch.assert_not_called()

    def test_infrastructure_failure_is_not_an_assertion_failure(self):
        driver = b"print('unexpected output')\n"
        obligation = replace(self.obligation, driver_digest=hashlib.sha256(driver).hexdigest())
        result = self.verifier.invoke(obligation, driver)
        self.assertEqual((result.outcome, result.reason), ("INFRASTRUCTURE_FAILURE", "driver-protocol"))
        sleeper = b"import time; time.sleep(10)\n"
        result = self.verifier.invoke(replace(obligation, driver_digest=hashlib.sha256(sleeper).hexdigest()), sleeper, timeout=1)
        self.assertEqual((result.outcome, result.reason), ("INFRASTRUCTURE_FAILURE", "driver-timeout"))

    def test_repeated_entropy_is_held_before_launch(self):
        verifier = FixtureVerifier(self.store, token_source=lambda size: "0" * (size * 2))
        verifier.invoke(self.obligation, DRIVER)
        with mock.patch.object(FixtureVerifier, "_run_driver", side_effect=AssertionError("unexpected launch")) as launch:
            with self.assertRaises(VerificationUnavailable):
                verifier.invoke(self.obligation, DRIVER)
            launch.assert_not_called()

    def test_sensitivity_controls_use_a_separate_private_store(self):
        private = BlobStore(self.root / "private-controls")
        bad = b"print('NO')\n"
        good = b"print('OK')\n# separate control\n"
        red = self.verifier.invoke_control(self.obligation, DRIVER, control_store=private, subject=bad, label="baseline")
        green = self.verifier.invoke_control(self.obligation, DRIVER, control_store=private, subject=good, label="known-fix")
        self.assertEqual((red.outcome, green.outcome), ("FAIL", "PASS"))
        self.assertEqual((red.kind, red.control_label), ("CONTROL", "baseline"))
        self.assertEqual((green.kind, green.control_label), ("CONTROL", "known-fix"))
        with self.assertRaises(FileNotFoundError):
            self.store.read(green.subject_digest)
        with self.assertRaises(ValueError):
            self.verifier.invoke_control(self.obligation, DRIVER, control_store=self.store, subject=good, label="same")
        self.assertEqual(self.verifier.invoke(self.obligation, DRIVER).kind, "SUBJECT")
