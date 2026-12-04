import tempfile
import unittest
from pathlib import Path

from forgeproof.ops.install import DeploymentError, check_against_pin, install_trusted_user_deployment, load_opencode_pin, sha256_file


class InstallPinTest(unittest.TestCase):
    def test_pin_file_matches_documented_version_and_has_linux_checksum(self):
        pin = load_opencode_pin()
        self.assertEqual(pin["version"], "1.19.6")
        check_against_pin(pin["linux_x64_binary_sha256"], pin, "Linux", "x86_64")

    def test_wrong_checksum_and_unpinned_platform_fail_closed(self):
        pin = load_opencode_pin()
        with self.assertRaisesRegex(DeploymentError, "not the pinned"):
            check_against_pin("0" * 64, pin, "Linux", "x86_64")
        with self.assertRaisesRegex(DeploymentError, "not qualified"):
            check_against_pin(pin["linux_x64_binary_sha256"], pin, "Darwin", "arm64")

    def test_install_with_pin_rejects_fixture_binary(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            binary = root / "opencode"
            binary.write_bytes(b"fixture")
            with self.assertRaisesRegex(DeploymentError, "pinned|not qualified"):
                install_trusted_user_deployment(
                    config_path=root / "c.json", backup_path=root / "b.json", binary_path=binary,
                    expected_binary_sha256=sha256_file(binary), plugin_entrypoint="forgeproof/tui.tsx",
                    socket_dir=root / "sock", pin=load_opencode_pin())
            self.assertFalse((root / "c.json").exists())

    def test_default_install_is_pinned_and_fixture_must_opt_out(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            binary = root / "opencode"
            binary.write_bytes(b"fixture")
            kw = dict(config_path=root / "c.json", backup_path=root / "b.json", binary_path=binary,
                      expected_binary_sha256=sha256_file(binary), plugin_entrypoint="forgeproof/tui.tsx",
                      socket_dir=root / "sock")
            with self.assertRaisesRegex(DeploymentError, "pinned|not qualified"):
                install_trusted_user_deployment(**kw)
            self.assertFalse((root / "c.json").exists())
            self.assertEqual(install_trusted_user_deployment(pin=None, **kw).binary_sha256, kw["expected_binary_sha256"])


if __name__ == "__main__":
    unittest.main()
