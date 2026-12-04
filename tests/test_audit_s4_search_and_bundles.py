"""Focused regression tests for Section 4 (Issues 4.1–4.5): Bundles, Waves, Ancestry MIS, Modes, Extreme."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.core.canonical import canonical_json
from forgeproof.search.ancestry import CandidateNode, SearchAncestryStore
from forgeproof.search.bundles import (
    BundleArchive,
    JointVerificationEvidence,
    ModuleCandidate,
    compute_integrated_tree_digest,
)
from forgeproof.search.extreme import ChallengeWave, evaluate_extreme_mode
from forgeproof.search.modes import evaluate_quality_mode
from forgeproof.search.waves import WaveAdmissionController
from forgeproof.storage.blobs import BlobStore


class Section4SearchAndBundlesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_4_1_bundle_verification_requires_signed_evidence_bound_to_exact_rebuilt_tree(self):
        blobs = BlobStore(self.root / "b41")
        journal = AuthorityJournal(
            self.root / "j41" / "j.jsonl",
            self.root / "w41" / "w.json",
            blobs,
            clock=lambda: 1000.0,
            require_distinct_witness_domain=True,
        )
        proj = AuthorityProjection(self.root / "p41.db", journal)
        trust = TrustCustodian(journal, proj, require_authenticated_custodian=False)
        v_priv, v_pub = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="c", key_id="ver-1", role="verifier", public_key=v_pub, operation_key="enr-v1")

        arch = BundleArchive()
        arch.register_candidate(ModuleCandidate("modA", "a1", 1, "v1", b"patch-a1"))
        arch.register_candidate(ModuleCandidate("modB", "b1", 1, "v1", b"patch-b1"))
        base_oid = "a" * 40
        glue = b"glue-bytes"

        # 1) Plain boolean True MUST be rejected when trust/require_signed_evidence is enabled!
        res_bool = arch.resolve_and_verify_bundle(
            merge_base_oid=base_oid,
            glue_bytes=glue,
            budget=2,
            verify_joint_fn=lambda _c, _g: True,
            trust=trust,
            require_signed_evidence=True,
        )
        self.assertEqual(res_bool.status, "NO_COMPATIBLE_BUNDLE")

        # 2) Signed receipt bound to a WRONG/sibling tree digest MUST be rejected!
        arch2 = BundleArchive()
        arch2.register_candidate(ModuleCandidate("modA", "a1", 1, "v1", b"patch-a1"))
        arch2.register_candidate(ModuleCandidate("modB", "b1", 1, "v1", b"patch-b1"))

        def sibling_evidence(combo, _g):
            wrong_tree = "f" * 64
            body = {
                "outcome": "PASS",
                "subject": "s" * 64,
                "tree_digest": wrong_tree,
                "build_digest": "d" * 64,
                "modules": {m: c.candidate_id for m, c in combo.items()},
            }
            rcpt = WitnessedReceipt(
                "r-bad", "ver-1", body, ed25519_sign(v_priv, b"forgeproof.receipt.v1\x00" + canonical_json(body))
            )
            return JointVerificationEvidence(wrong_tree, "s" * 64, "d" * 64, rcpt)

        res_sib = arch2.resolve_and_verify_bundle(
            merge_base_oid=base_oid,
            glue_bytes=glue,
            budget=2,
            verify_joint_fn=sibling_evidence,
            trust=trust,
            require_signed_evidence=True,
        )
        self.assertEqual(res_sib.status, "NO_COMPATIBLE_BUNDLE")

        # 3) Properly bound Ed25519 verifier receipt over exact rebuilt tree succeeds!
        arch3 = BundleArchive()
        arch3.register_candidate(ModuleCandidate("modA", "a1", 1, "v1", b"patch-a1"))
        arch3.register_candidate(ModuleCandidate("modB", "b1", 1, "v1", b"patch-b1"))

        def valid_evidence(combo, g):
            tree = compute_integrated_tree_digest(merge_base_oid=base_oid, glue_bytes=g, combo=combo)
            prod = hashlib.sha256(b"sealed-integrated-binary").hexdigest()
            bld = hashlib.sha256(b"signed-build-record").hexdigest()
            body = {
                "outcome": "PASS",
                "subject": prod,
                "tree_digest": tree,
                "build_digest": bld,
                "modules": {m: c.candidate_id for m, c in combo.items()},
            }
            rcpt = WitnessedReceipt(
                "r-ok", "ver-1", body, ed25519_sign(v_priv, b"forgeproof.receipt.v1\x00" + canonical_json(body))
            )
            return JointVerificationEvidence(tree, prod, bld, rcpt)

        res_ok = arch3.resolve_and_verify_bundle(
            merge_base_oid=base_oid,
            glue_bytes=glue,
            budget=2,
            verify_joint_fn=valid_evidence,
            trust=trust,
            require_signed_evidence=True,
        )
        self.assertEqual(res_ok.status, "VERIFIED_BUNDLE")
        self.assertIsNotNone(res_ok.bundle)
        self.assertTrue(res_ok.bundle.verified)
        self.assertEqual(res_ok.bundle.sealed_product_digest, hashlib.sha256(b"sealed-integrated-binary").hexdigest())
        proj.close()

    def test_4_2_wave_admission_idempotent_on_exact_retry_and_rejects_mutated_replay(self):
        blobs = BlobStore(self.root / "b42")
        journal = AuthorityJournal(
            self.root / "j42" / "j.jsonl",
            self.root / "w42" / "w.json",
            blobs,
            clock=lambda: 1000.0,
            require_distinct_witness_domain=True,
        )
        proj = AuthorityProjection(self.root / "p42.db", journal)
        journal.mint_incarnation("boot", reason="t42")
        journal.append(
            "CONTRACT_ADMITTED", "task-42", "admit:42",
            {"repository": "r", "principal": "o", "release": "rel", "epoch_id": "ep-1", "deadline": 5000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        proj.replay()
        res = ReservationLedger(journal, proj, pool_limits={"waves": 5})
        ctrl = WaveAdmissionController(journal, proj, res)

        first = ctrl.admit_wave(
            task="task-42", wave_id="w1", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1,
            hypothesis_label="hyp-1", criterion="c1", error_class="ValueError", failure_location="f.py:10",
            failure_trace="err 0x1234abcd", operation_key="op-w1",
        )
        self.assertTrue(first.admitted)
        self.assertEqual(first.novelty_credit, 1)

        # Exact lost-ACK retry with same operation_key MUST return original admitted wave + reservation_key!
        retry = ctrl.admit_wave(
            task="task-42", wave_id="w1", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1,
            hypothesis_label="hyp-1", criterion="c1", error_class="ValueError", failure_location="f.py:10",
            failure_trace="err 0x1234abcd", operation_key="op-w1",
        )
        self.assertEqual(retry, first)

        # Mutated payload under same operation_key MUST raise JournalConflictError!
        with self.assertRaises(JournalConflictError):
            ctrl.admit_wave(
                task="task-42", wave_id="w1", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1,
                hypothesis_label="MUTATED-hyp", criterion="c1", error_class="ValueError", failure_location="f.py:10",
                failure_trace="err 0x1234abcd", operation_key="op-w1",
            )
        proj.close()

    def test_4_3_exact_mis_is_order_invariant_and_missing_or_nan_metrics_never_win(self):
        # Star conflict graph: 'a-hub' shares exposures with BOTH 'b-leaf1' and 'c-leaf2',
        # while 'b-leaf1' and 'c-leaf2' are mutually design-independent!
        # Greedy lexicographical order picks 'a-hub' first and gets 1; exact MIS ALWAYS gets 2!
        store = SearchAncestryStore(self.root / "anc43.db")
        try:
            store.record_candidate(CandidateNode("a-hub", "t43", "p0", "s0", "fam-0", (), ("e1", "e2"), True, True, {"latency_ms": 50.0}))
            store.record_candidate(CandidateNode("b-leaf1", "t43", "p1", "s1", "fam-1", (), ("e1",), True, True, {"latency_ms": 40.0}))
            store.record_candidate(CandidateNode("c-leaf2", "t43", "p2", "s2", "fam-2", (), ("e2",), True, True, {"latency_ms": 30.0}))
            self.assertEqual(store.count_distinct_eligible_approaches("t43"), 2)

            # Candidate missing latency_ms MUST NOT silently get 0.0 and beat latency_ms=30.0!
            store.record_candidate(CandidateNode("d-missing", "t43", "p3", "s3", "fam-3", (), ("e3",), True, True, {}))
            dec_missing = evaluate_quality_mode(task="t43", mode="high", ancestry=store)
            self.assertEqual(dec_missing.status, "HOLD_MISSING_METRICS")
            self.assertIsNone(dec_missing.selected_candidate_id)

            # Non-finite NaN metric MUST ALSO hold!
            store2 = SearchAncestryStore(self.root / "anc43_nan.db")
            try:
                store2.record_candidate(CandidateNode("c1", "t43b", "p1", "s1", "fam-1", (), (), True, True, {"latency_ms": 20.0}))
                store2.record_candidate(CandidateNode("c2", "t43b", "p2", "s2", "fam-2", (), (), True, True, {"latency_ms": float("nan")}))
                dec_nan = evaluate_quality_mode(task="t43b", mode="high", ancestry=store2)
                self.assertEqual(dec_nan.status, "HOLD_MISSING_METRICS")
                self.assertIsNone(dec_nan.selected_candidate_id)
            finally:
                store2.close()
        finally:
            store.close()

    def test_4_4_extreme_mode_deduplicates_wave_ids_and_rejects_incumbent_cycles(self):
        # Repeating the exact same wave_id twice MUST NOT earn 2 powered-no-gain credits!
        w_dup = ChallengeWave("w1", "latency", "c1", novel=True, powered=True, statistical_power=0.90, material_improvement_confirmed=False)
        res_dup = evaluate_extreme_mode(
            initial_incumbent_id="c1",
            applicable_axes=("latency",),
            waves=[w_dup, w_dup],
            required_powered_no_gain_waves=2,
            residual_risk_reviewer_approved=True,
            expired=True,  # T081: shortfall is emitted on expiry; before expiry the decision is EXTREME_PENDING
        )
        self.assertEqual(res_dup.status, "QUALITY_SHORTFALL")
        self.assertEqual(res_dup.powered_no_gain_waves_for_incumbent, 1)

        # Cycling back to a retired incumbent MUST be ignored.
        waves_cycle = [
            ChallengeWave("w-up", "latency", "c1", novel=True, powered=True, statistical_power=0.9, material_improvement_confirmed=True, new_incumbent_id="c2"),
            ChallengeWave("w-back", "latency", "c2", novel=True, powered=True, statistical_power=0.9, material_improvement_confirmed=True, new_incumbent_id="c1"),
            ChallengeWave("w-c1-old", "latency", "c1", novel=True, powered=True, statistical_power=0.9, material_improvement_confirmed=False),
        ]
        res_cycle = evaluate_extreme_mode(
            initial_incumbent_id="c1",
            applicable_axes=("latency",),
            waves=waves_cycle,
            required_powered_no_gain_waves=1,
            residual_risk_reviewer_approved=True,
        )
        self.assertEqual(res_cycle.incumbent_id, "c2")
        self.assertEqual(res_cycle.powered_no_gain_waves_for_incumbent, 0)

    def test_4_5_bundle_archive_persists_across_restart_and_enumerates_lazily(self):
        store_file = self.root / "bundle_archive.json"
        # 5 modules x 20 candidates = 3,200,000 combinations -> must NOT materialize Cartesian product!
        arch = BundleArchive(storage_path=store_file)
        for m in range(5):
            for c in range(20):
                arch.register_candidate(
                    ModuleCandidate(f"m{m}", f"m{m}-c{c}", c, f"sig-{c}", f"p-{m}-{c}".encode()),
                    pruned_reason="rank" if c > 0 else None,
                )

        res1 = arch.resolve_and_verify_bundle(
            merge_base_oid="0" * 40,
            glue_bytes=b"g",
            budget=3,
            verify_joint_fn=lambda _c, _g: False,
            max_unexplored_report=5,
        )
        self.assertEqual(res1.status, "BUDGET_EXHAUSTED_UNEXPLORED")
        self.assertEqual(res1.evaluations_used, 3)
        self.assertEqual(len(res1.unexplored_combinations), 5)
        self.assertTrue(res1.has_more_unexplored)
        self.assertEqual(res1.next_cursor, 3)

        # Reopen archive from disk: cursor, tried_keys, and reopened candidates survive restart!
        reopened = BundleArchive(storage_path=store_file)
        self.assertEqual(reopened.cursor, 3)
        self.assertEqual(len(reopened.tried_keys), 3)
        res2 = reopened.resolve_and_verify_bundle(
            merge_base_oid="0" * 40,
            glue_bytes=b"g",
            budget=2,
            verify_joint_fn=lambda _c, _g: False,
            max_unexplored_report=5,
        )
        self.assertEqual(res2.evaluations_used, 2)
        self.assertEqual(res2.next_cursor, 5)
        self.assertEqual(len(reopened.tried_keys), 5)


if __name__ == "__main__":
    unittest.main()
