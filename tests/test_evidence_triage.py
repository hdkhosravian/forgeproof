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

    def test_owner_approved_criterion_and_plan_are_atomic_and_usable(self):
        import copy
        from forgeproof.verify.obligations import compile_fixture_plan
        from forgeproof.verify.triage import approve_fixture_requirement

        self.ingest(self.diagnostic(kind='new_requirement', criterion='extra'))
        amendment_body = {'task': self.fx.task, 'expected_version': 1, 'expected_contract_version': 1,
                          'changes': {'criteria': ['positive', 'extra']}}
        amendment = self.fx.task_fixture.sign('owner', 'amendment', amendment_body)
        plan_body = copy.deepcopy(self.fx.plan)
        plan_body.update(contract='contract-2', plan='plan-2')
        plan_body['criteria'].append({**plan_body['criteria'][0], 'id': 'extra', 'description': 'additional public check'})
        plan = self.fx.task_fixture.sign('owner', 'verification_plan', plan_body)
        args = dict(observation=self.fx.build.observation, store=self.fx.build.store,
                    drivers={'positive-driver': fixtures.DRIVER}, trusted_verifiers=self.fx.trust,
                    revoked=self.fx.revoked, excluded_keys=self.fx.excluded)
        def approve(approved_plan):
            return approve_fixture_requirement(self.fx.service, 'alice', 'approve-extra', 1, 'diagnostic-1',
                                               amendment, approved_plan, self.result.obligation, **args)
        with self.assertRaises(ValueError):
            approve(replace(plan, signature=bytes(64)))
        self.assertEqual(self.fx.db.execute('SELECT version FROM states WHERE entity=?', (self.fx.task,)).fetchone()[0], 1)
        self.assertEqual(self.fx.db.execute('SELECT COUNT(*) FROM fixture_plans').fetchone()[0], 0)
        result = approve(plan)
        self.assertEqual(result['disposition'], 'NEW_REQUIREMENT_APPROVED')
        self.assertEqual((result['contract_version'], result['plan_version']), (2, 2))
        self.assertEqual(approve(plan), result)
        self.assertEqual(self.assess(), 'STALE_PLAN')
        obligations = compile_fixture_plan(plan, expected_task=self.fx.task, expected_repository='fixture',
            expected_contract='contract-2', expected_plan='plan-2', policy=self.fx.service.policy,
            delegation=None, keys=self.fx.service.keys, owners={'owner'}, controllers={'controller'},
            drivers={'positive-driver': fixtures.DRIVER}, observation=self.fx.build.observation,
            store=self.fx.build.store, approved_amendment=amendment)
        self.assertEqual({item.criterion for item in obligations}, {'positive', 'extra'})
        self.assertTrue(all(assess_fixture_eligibility(self.fx.service, 'alice', item,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded) == 'OPEN'
            for item in obligations))

        from forgeproof.verify.receipts import FixtureReceiptIssuer
        issuer = FixtureReceiptIssuer(self.fx.verifier, signer='verifier', sign=self.fx.private.sign,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded,
            policy=self.fx.service.policy, delegation=None, keys=self.fx.service.keys,
            owners={'owner'}, controllers={'controller'}, drivers={'positive-driver': fixtures.DRIVER},
            task=self.fx.task, repository='fixture', contract='contract-2', plan='plan-2',
            approved_amendment=amendment)
        issued = issuer.issue(plan, self.fx.build.observation, 'extra')
        self.assertEqual(issued.observation.outcome, 'PASS')
        self.assertTrue(self.fx.accept(issued.receipt, issued.obligation))
        self.assertEqual(assess_fixture_eligibility(self.fx.service, 'alice', issued.obligation,
            trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded), 'COVERED')

    def test_frontier_hold_disjoint_keys_and_bool_version_rejection(self):
        from forgeproof.verify.triage import approve_fixture_requirement
        self.fx.db.execute('INSERT INTO fixture_evidence_state VALUES (?, 3, 2)', (self.fx.task,))
        self.assertEqual(self.assess(), 'HOLD_EVIDENCE_FRONTIER')
        self.fx.db.execute('DELETE FROM fixture_evidence_state WHERE task=?', (self.fx.task,))
        # Passing empty excluded_keys still rejects a verifier aliasing an owner/controller key.
        aliased_trust = {'verifier': self.fx.service.keys['owner']}
        with self.assertRaises(ValueError):
            assess_fixture_eligibility(self.fx.service, 'alice', self.result.obligation,
                trusted_verifiers=aliased_trust, revoked=self.fx.revoked, excluded_keys=())
        dummy = self.fx.task_fixture.sign('owner', 'amendment', {})
        with self.assertRaises(ValueError):
            approve_fixture_requirement(self.fx.service, 'alice', 'bool-ver', True, 'diagnostic-1',
                dummy, dummy, self.result.obligation, observation=self.fx.build.observation,
                store=self.fx.build.store, drivers={'positive-driver': fixtures.DRIVER},
                trusted_verifiers=self.fx.trust, revoked=self.fx.revoked, excluded_keys=self.fx.excluded)
