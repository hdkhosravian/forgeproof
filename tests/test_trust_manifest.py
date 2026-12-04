"""Independently installed trust manifest and strict-by-default custodian authentication."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.crypto import ed25519_generate_keypair
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.trust import (
    TrustCustodian,
    TrustCustodyError,
    sign_enrollment_request,
    sign_revocation_request,
)
from forgeproof.storage.blobs import BlobStore

ROOT = Path(__file__).resolve().parents[1]


def manifest(*keys):
    return json.dumps({"schema": "forgeproof.trust-manifest.v1", "keys": [
        {"key_id": k, "role": r, "public_key_hex": p.hex()} for k, r, p in keys]}).encode()


class TrustManifestTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.addCleanup(self._tmp.cleanup)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(self.root / "j" / "j.log", self.root / "w" / "w.json", self.blobs)
        self.proj = AuthorityProjection(self.root / "p.sqlite", self.journal)
        self.addCleanup(self.proj.close)
        self.trust = TrustCustodian(self.journal, self.proj)
        self.c_priv, self.c_pub = ed25519_generate_keypair()
        self.v_priv, self.v_pub = ed25519_generate_keypair()

    def test_default_denies_unsigned_enrollment_and_revocation(self):
        self.assertTrue(self.trust.require_authenticated_custodian)
        with self.assertRaises(TrustCustodyError):
            self.trust.enroll_key(custodian_id="anyone", key_id="v1", role="verifier", public_key=self.v_pub,
                                  operation_key="e1")
        self.trust.install_manifest(manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub)))
        with self.assertRaises(TrustCustodyError):
            self.trust.revoke_key(custodian_id="c1", key_id="v1", compromised_at_seq=5, reason="x",
                                  operation_key="r1")

    def test_manifest_installs_keys_replays_and_enables_signed_changes(self):
        data = manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub))
        first = self.trust.install_manifest(data)
        again = self.trust.install_manifest(data)
        self.assertEqual([k.enrolled_seq for k in first], [k.enrolled_seq for k in again])
        self.assertEqual(self.trust.get_key("v1").role, "verifier")
        b_priv, b_pub = ed25519_generate_keypair()
        sig = sign_enrollment_request(self.c_priv, custodian_id="c1", key_id="b1", role="builder", public_key=b_pub)
        self.trust.enroll_key(custodian_id="c1", key_id="b1", role="builder", public_key=b_pub,
                              operation_key="e-b1", custodian_signature=sig)
        rsig = sign_revocation_request(self.c_priv, custodian_id="c1", key_id="v1", compromised_at_seq=99,
                                       reason="lost")
        self.assertGreater(self.trust.revoke_key(custodian_id="c1", key_id="v1", compromised_at_seq=99,
                                                 reason="lost", operation_key="r-v1", custodian_signature=rsig), 0)

    def test_invalid_or_conflicting_manifest_is_rejected(self):
        good = manifest(("c1", "custodian", self.c_pub))
        for bad in (b"", b"{}", manifest(("v1", "verifier", self.v_pub)),
                    manifest(("c1", "custodian", self.c_pub), ("c1", "verifier", self.v_pub)),
                    manifest(("c1", "custodian", self.c_pub), ("v2", "verifier", self.c_pub)),
                    manifest(("c1", "custodian", self.c_pub), ("v2", "root", self.v_pub)),
                    b'{"schema":"forgeproof.trust-manifest.v1","keys":[],"keys":[]}'):
            with self.subTest(bad=bad[:40]), self.assertRaises((TrustCustodyError, ValueError)):
                self.trust.install_manifest(bad)
        self.trust.install_manifest(good)
        with self.assertRaisesRegex(TrustCustodyError, "conflicts"):
            self.trust.install_manifest(manifest(("c9", "custodian", self.v_pub)))

    def test_manifest_cannot_be_installed_over_keys_that_did_not_come_from_it(self):
        data = manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub))
        self.trust.enroll_key(custodian_id="c1", key_id="c1", role="custodian", public_key=self.c_pub,
                              operation_key="boot", bootstrap_root_custodian=True)
        with self.assertRaisesRegex(TrustCustodyError, "conflicts"):
            self.trust.install_manifest(data)
        self.assertIsNone(self.trust.get_key("v1"))

    def test_superset_manifest_cannot_add_keys_without_custodian_signature(self):
        base = manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub))
        self.trust.install_manifest(base)
        _, extra = ed25519_generate_keypair()
        bigger = manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub), ("b9", "builder", extra))
        with self.assertRaisesRegex(TrustCustodyError, "conflicts"):
            self.trust.install_manifest(bigger)
        self.assertIsNone(self.trust.get_key("b9"))
        self.trust.install_manifest(base)  # byte-identical replay stays idempotent

    def test_cli_installs_manifest_and_signed_revoke_requires_custodian_key(self):
        state = self.root / "state"
        path = self.root / "manifest.json"
        path.write_bytes(manifest(("c1", "custodian", self.c_pub), ("v1", "verifier", self.v_pub)))
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "scripts" / "forgeproof_ops.py"), *a],
                                        capture_output=True, text=True, cwd=ROOT)
        ok = run("install-trust-manifest", "--state-dir", str(state), "--manifest", str(path))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        base = ("revoke-key", "--state-dir", str(state), "--key-id", "v1", "--custodian-id", "c1",
                "--compromised-at-seq", "50", "--reason", "lost")
        self.assertEqual(run(*base).returncode, 1)
        self.assertEqual(run(*base, "--custodian-private-key-hex", self.c_priv.hex()).returncode, 0)


if __name__ == "__main__":
    unittest.main()
