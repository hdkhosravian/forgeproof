"""Isolated installer/rollback checks; no real user configuration is touched."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgeproof.ops import fixture_install as installer


class FixtureInstallTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.config = root / 'config'
        self.config.mkdir(mode=0o700)
        self.binary = root / 'opencode'
        self.binary.write_bytes(b'fake pinned executable for isolated installer tests')
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.pin = mock.patch.object(installer, 'BINARY_SHA256', self.digest)
        self.pin.start()
        self.initial = {'theme': 'unrelated-theme', 'keybinds': {'leader': 'ctrl+x'}}
        (self.config / 'tui.json').write_text(json.dumps(self.initial))

    def tearDown(self):
        self.pin.stop()
        self.temp.cleanup()

    def test_install_check_and_rollback_preserve_user_settings_and_data(self):
        self.assertEqual(installer.install(self.config, self.binary)['status'], 'installed-fixture')
        manifest = installer.inspect(self.config)
        self.assertEqual(manifest['files']['bin/opencode'], self.digest)
        current = json.loads((self.config / 'tui.json').read_text())
        self.assertEqual(current['theme'], self.initial['theme'])
        self.assertEqual(current['keybinds'], self.initial['keybinds'])
        data = self.config / installer.DATA_NAME / 'state' / 'user-state'
        data.write_text('keep me')
        extra = self.config / installer.NAME / 'user-extra'
        extra.write_text('keep this too')
        extra_directory = self.config / installer.NAME / 'user-empty-directory'
        extra_directory.mkdir()
        current['keybinds']['unrelated'] = 'ctrl+y'
        current['plugin'].append('/other/trusted-plugin.tsx')
        (self.config / 'tui.json').write_text(json.dumps(current))
        with self.assertRaises(ValueError):
            installer.inspect(self.config)
        self.assertEqual(installer.rollback(self.config)['status'], 'removed-fixture')
        after = json.loads((self.config / 'tui.json').read_text())
        self.assertEqual(after['theme'], 'unrelated-theme')
        self.assertEqual(after['keybinds']['unrelated'], 'ctrl+y')
        self.assertEqual(after['plugin'], ['/other/trusted-plugin.tsx'])
        self.assertEqual(data.read_text(), 'keep me')
        self.assertEqual(extra.read_text(), 'keep this too')
        self.assertTrue(extra_directory.is_dir())

    def test_wrong_binary_and_conflicting_plugin_do_not_change_config(self):
        original = (self.config / 'tui.json').read_bytes()
        self.binary.write_bytes(b'wrong bytes')
        with self.assertRaises(ValueError):
            installer.install(self.config, self.binary)
        self.assertEqual((self.config / 'tui.json').read_bytes(), original)
        self.assertFalse((self.config / installer.NAME).exists())
        self.binary.write_bytes(b'fake pinned executable for isolated installer tests')
        settings = {**self.initial, 'plugin': ['/unreviewed/plugin.tsx']}
        (self.config / 'tui.json').write_text(json.dumps(settings))
        with self.assertRaises(ValueError):
            installer.install(self.config, self.binary)
        self.assertEqual(json.loads((self.config / 'tui.json').read_text()), settings)
        self.assertFalse((self.config / installer.NAME).exists())

    def test_changed_install_cannot_be_deleted_and_missing_plugin_can_recover(self):
        installer.install(self.config, self.binary)
        target = self.config / installer.NAME / 'plugin/tui.tsx'
        original = target.read_bytes()
        target.write_bytes(b'user-modified')
        before = (self.config / 'tui.json').read_bytes()
        with self.assertRaises(ValueError):
            installer.rollback(self.config)
        self.assertEqual((self.config / 'tui.json').read_bytes(), before)
        self.assertEqual(target.read_bytes(), b'user-modified')
        target.write_bytes(original)
        changed = json.loads(before)
        changed['plugin'][0][1]['socket'] = '/different/socket'
        (self.config / 'tui.json').write_text(json.dumps(changed))
        with self.assertRaises(ValueError):
            installer.rollback(self.config)
        self.assertEqual(json.loads((self.config / 'tui.json').read_text()), changed)
        settings = json.loads(before)
        settings.pop('plugin')
        (self.config / 'tui.json').write_text(json.dumps(settings))
        # A missing file can result from a previous interrupted rollback.
        target.unlink()
        self.assertEqual(installer.rollback(self.config)['status'], 'removed-fixture')
        self.assertEqual(json.loads((self.config / 'tui.json').read_text()), self.initial)

    def test_preexisting_empty_plugin_setting_is_preserved(self):
        settings = {**self.initial, 'plugin': []}
        (self.config / 'tui.json').write_text(json.dumps(settings))
        installer.install(self.config, self.binary)
        installer.rollback(self.config)
        self.assertEqual(json.loads((self.config / 'tui.json').read_text()), settings)

    def test_install_is_private_under_permissive_umask(self):
        import os
        previous = os.umask(0o022)
        try:
            installer.install(self.config, self.binary)
            installer.inspect(self.config)
            parent = self.config / installer.NAME / 'forgeproof/ops'
            self.assertEqual(parent.stat().st_mode & 0o777, 0o700)
        finally:
            os.umask(previous)

    def test_atomic_publish_never_replaces_an_existing_directory(self):
        source = self.config / 'staged'
        target = self.config / 'existing'
        source.mkdir()
        target.mkdir()
        with self.assertRaises(OSError):
            installer._rename_new(source, target)
        self.assertTrue(source.is_dir())
        self.assertTrue(target.is_dir())
