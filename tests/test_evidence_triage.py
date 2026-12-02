"""Independent diagnostics in the local unwitnessed fixture."""
import unittest
from dataclasses import replace

from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.storage.sqlite import StateConflict
from forgeproof.verify.triage import assess_fixture_eligibility, ingest_fixture_diagnostic
import test_fixture_receipts as fixtures


class EvidenceTriageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.FixtureReceiptLedgerTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.FixtureReceiptLedgerTest.tearDownClass()

    def setUp(self):
        self.fx = fixtures.FixtureReceiptLedgerTest('runTest')
        self.fx.setUp()
        self.result = self.fx.issue()
        self.fx.accept(self.result.receipt, self.result.obligation)
        self.evidence = self.fx.build.store.seal(self.fx.build.store.stage(b'fixture diagnostic evidence'))

    def tearDown(self):
        self.fx.tearDown()

    def diagnostic(self, **changes):
        obligation = self.result.obligation
        body = {'id': 'diagnostic-1', 'task': obligation.task, 'subject': obligation.subject_digest,
                'criterion': obligation.criterion, 'kind': 'contradiction',
                'definition': obligation.definition_digest, 'evidence': self.evidence}
        body.update(changes)
        return SignedDocument(body, 'verifier', self.fx.private.sign(signing_bytes('diagnostic', body)))

    def ingest(self, document, principal='alice'):
        return ingest_fixture_diagnostic(self.fx.service, principal, document, self.result.obligation,
            store=self.fx.build.store, trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded)

    def assess(self):
        return assess_fixture_eligibility(self.fx.service, 'alice', self.result.obligation,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded)

    def test_contradiction_blocks_and_duplicate_gets_no_credit(self):
        self.assertEqual(self.assess(), 'COVERED')
        first = self.ingest(self.diagnostic())
        self.assertEqual(first, {'disposition': 'CONTRADICTION_PENDING', 'revision': 1, 'credit': 0})
        self.assertEqual(self.ingest(self.diagnostic()), first)
        self.assertEqual(self.ingest(self.diagnostic(id='diagnostic-2'))['disposition'], 'DUPLICATE_CLOSED')
        self.assertEqual(self.assess(), 'HOLD_CONTRADICTION')
        self.assertEqual(self.fx.count(self.result.obligation), 1)
        self.assertEqual(self.fx.db.execute("SELECT COUNT(*) FROM fixture_diagnostics WHERE disposition='CONTRADICTION_PENDING'").fetchone()[0], 1)

    def test_unauthorized_forged_and_reused_identity_are_rejected(self):
        with self.assertRaises((ValueError, PermissionError, LookupError)):
            self.ingest(self.diagnostic(), principal='mallory')
        with self.assertRaises(ValueError):
            self.ingest(replace(self.diagnostic(), signature=bytes(64)))
        self.ingest(self.diagnostic())
        with self.assertRaises(StateConflict):
            self.ingest(self.diagnostic(kind='irrelevant'))
        self.fx.revoked.add('verifier')
        with self.assertRaises(ValueError):
            self.ingest(self.diagnostic(id='diagnostic-2'))
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_diagnostics').fetchone()[0], 1)
