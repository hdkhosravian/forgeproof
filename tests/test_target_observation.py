"""Point-in-time target freshness in an isolated bare Git fixture."""
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from forgeproof.delivery.target import observe_fixture_target
import test_fake_attempt as fixtures


class TargetObservationTest(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.FakeAttemptTest('runTest')
        self.fixture.setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / 'origin.git'
        self.git('init', '--bare', str(self.repo), repository=False)
        tree = self.git('mktree', input=b'')
        self.base = self.git('commit-tree', tree, '-m', 'base', input=b'')
        self.next = self.git('commit-tree', tree, '-p', self.base, '-m', 'next', input=b'')
        self.git('update-ref', 'refs/heads/main', self.base)
        self.grant = self.fixture.sign('owner', 'fixture_grant', {**self.fixture.grant.body, 'base': self.base})

    def tearDown(self):
        self.temp.cleanup()
        self.fixture.tearDown()

    def git(self, *args, input=None, repository=True):
        import os
        env = dict(os.environ, GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                   GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        cmd = ['git'] + (['--git-dir', str(self.repo)] if repository else []) + list(args)
        return subprocess.run(cmd, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, check=True).stdout.decode().strip()

    def observe(self, grant=None, repositories=None):
        return observe_fixture_target(grant or self.grant, policy=self.fixture.service.policy, delegation=None,
            keys=self.fixture.service.keys, owners={'owner'}, controllers={'controller'}, request=self.fixture.request,
            repositories=repositories or {'fixture': self.repo}, clock=lambda: 1234)

    def test_ref_move_and_unavailable_observation_block_freshness(self):
        first = self.observe()
        self.assertEqual((first.status, first.observed, first.observed_at), ('MATCHED_AT_OBSERVATION', self.base, 1234))
        self.git('update-ref', 'refs/heads/main', self.next, self.base)
        moved = self.observe()
        self.assertEqual((moved.status, moved.expected, moved.observed), ('STALE', self.base, self.next))
        self.git('update-ref', '-d', 'refs/heads/main')
        self.assertEqual((self.observe().status, self.observe().observed), ('UNKNOWN', None))
        self.assertEqual(self.observe(repositories={'fixture': self.repo / 'missing'}).status, 'UNKNOWN')
        with mock.patch('forgeproof.delivery.target.subprocess.run', side_effect=OSError('unavailable')):
            self.assertEqual(self.observe().status, 'UNKNOWN')

    def test_invalid_authority_is_denied_before_git(self):
        with mock.patch('forgeproof.delivery.target.subprocess.run') as run:
            with self.assertRaises(ValueError):
                self.observe(replace(self.grant, signature=bytes(64)))
            with self.assertRaises(ValueError):
                self.observe(self.fixture.sign('controller', 'fixture_grant', self.grant.body))
            run.assert_not_called()
