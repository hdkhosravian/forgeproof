"""Acceptance and regression tests for T074–T084 (Search ancestry, waves, roles, matrix, repair, quality modes, bundles, confirmation)."""
from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.evaluation.comparison import TaskRunObservation, compare_search_arms
from forgeproof.evaluation.confirmation import (
    ConfirmationDesign,
    ConfirmationLedger,
    LookBudgetExhaustedError,
)
from forgeproof.gateway.profiles import ProfileBroker, RouteProfile
from forgeproof.gateway.roles import MultiRoleGateway, RoleBoundaryError
from forgeproof.search.ancestry import CandidateNode, SearchAncestryStore
from forgeproof.search.bundles import BundleArchive, ModuleCandidate
from forgeproof.search.extreme import ChallengeWave, evaluate_extreme_mode
from forgeproof.search.matrix import run_diagnostic_matrix
from forgeproof.search.modes import evaluate_quality_mode
from forgeproof.search.repair import reproduce_and_repair
from forgeproof.search.waves import WaveAdmissionController
from forgeproof.storage.blobs import BlobStore


class S5SearchAndModesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log",
            self.root / "w" / "hw.json",
            self.blobs,
            domain_id="s5-search",
            clock=lambda: 1000.0,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED",
            "task-1",
            "admit:task-1",
            {
                "repository": "repo/demo",
                "principal": "owner-1",
                "release": "rel-1",
                "epoch_id": "ep-1",
                "deadline": 5000,
                "scope": ["a.py"],
                "criteria": ["c1"],
            },
            incarnation=1,
        )
        self.proj.replay()

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_t074_t075_incumbent_conservation_ancestry_and_wave_dedup_across_restart(self) -> None:
        db = self.root / "ancestry.sqlite"
        store = SearchAncestryStore(db)
        c1 = CandidateNode("c1", "task-1", "p1", "s1", "fam-A", (), ("exp-1",), True, True, {"latency_ms": 100.0})
        c_copy = CandidateNode("c2", "task-1", "p2", "s2", "fam-B", ("c1",), ("exp-2",), True, True, {"latency_ms": 95.0})
        c_shared_exp = CandidateNode("c3", "task-1", "p3", "s3", "fam-C", (), ("exp-1",), True, True, {"latency_ms": 90.0})
        c_indep = CandidateNode("c4", "task-1", "p4", "s4", "fam-D", (), ("exp-4",), True, True, {"latency_ms": 80.0})
        c_fail = CandidateNode("c5", "task-1", "p5", "s5", "fam-E", (), (), False, False, {"latency_ms": 10.0})
        for node in (c1, c_copy, c_shared_exp, c_indep, c_fail):
            store.record_candidate(node)
        store.close()

        # Reopen after simulated restart: passing incumbent conserved despite failed branch!
        reopened = SearchAncestryStore(db)
        self.assertEqual(reopened.get_incumbent("task-1").candidate_id, "c1")
        self.assertFalse(reopened.are_design_independent("c1", "c2"))  # shared ancestry
        self.assertFalse(reopened.are_design_independent("c1", "c3"))  # shared exposure
        self.assertTrue(reopened.are_design_independent("c1", "c4"))
        self.assertEqual(reopened.count_distinct_eligible_approaches("task-1"), 2)
        reopened.close()

        # T075: Renamed hypothesis + different volatile hex hash gets ZERO novelty after restart!
        res = ReservationLedger(self.journal, self.proj, pool_limits={"waves": 5})
        waves = WaveAdmissionController(self.journal, self.proj, res)
        w1 = waves.admit_wave(
            task="task-1", wave_id="w1", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1,
            hypothesis_label="hyp-alpha", criterion="c1", error_class="AssertionError",
            failure_location="app.py:42", failure_trace="failed at obj 0xdeadbeef1234", operation_key="wop-1",
        )
        self.assertTrue(w1.admitted)
        self.assertEqual(w1.novelty_credit, 1)

        # Fresh WaveAdmissionController after restart sees the journaled discriminator!
        waves_restarted = WaveAdmissionController(self.journal, self.proj, res)
        w2 = waves_restarted.admit_wave(
            task="task-1", wave_id="w2", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1,
            hypothesis_label="renamed-hyp-beta", criterion="c1", error_class="AssertionError",
            failure_location="app.py:42", failure_trace="failed at obj 0x9999aaaa8888", operation_key="wop-2",
        )
        self.assertFalse(w2.admitted)
        self.assertEqual(w2.novelty_credit, 0)

    def test_t076_t077_t078_roles_diagnostic_matrix_and_reproduce_repair(self) -> None:
        broker = ProfileBroker(allowlisted_profiles={"p-roles"}, clock=lambda: 1000.0)
        broker.register_profile(
            RouteProfile("p-roles", "v1", "https://api", "r1", "broker_api_key", "haiku", "claude-haiku-4-5", None, 200000, frozenset({"text"}), True, True, "u", 10, frozenset({"A"}), frozenset({"proposer", "selector", "diagnostic_test_author"}), "a" * 64),
            broker_credential_ref="vault:roles",
        )
        gw = MultiRoleGateway(broker)
        p_out = gw.invoke_proposer(profile_id="p-roles", compartments=frozenset({"A"}), prompt="ideas", handler=lambda _: {"patch": "p1"})
        d_out = gw.invoke_diagnostic_author(profile_id="p-roles", compartments=frozenset({"A"}), spec_context="c1", handler=lambda _: {"test": "t_diag"})
        self.assertEqual(d_out.output["tier"], "T3_DIAGNOSTIC")
        self.assertEqual(p_out.settlement, "APPLIED")

        # Selector MUST choose only an offered candidate.
        with self.assertRaises(RoleBoundaryError):
            gw.invoke_selector(profile_id="p-roles", compartments=frozenset({"A"}), offered_candidate_ids=("c1", "c2"), eligible_candidate_ids=frozenset({"c1", "c2"}), handler=lambda _: "invented-c9")
        sel = gw.invoke_selector(profile_id="p-roles", compartments=frozenset({"A"}), offered_candidate_ids=("c1", "c2"), eligible_candidate_ids=frozenset({"c1", "c2"}), handler=lambda offered: offered[1])
        self.assertEqual(sel.output["selected"], "c2")

        # T077: Patch-by-test matrix keeps missing cells UNKNOWN and malformed tests non-blocking.
        def run_cell(subj: str, tid: str) -> tuple[str, str]:
            if tid == "t_bad":
                raise SyntaxError("malformed generated test")
            if subj == "BASE":
                return ("FAIL", "baseline red")
            return ("PASS" if subj == "c1" else "FAIL", "checked")

        mat = run_diagnostic_matrix(candidates=("c1", "c2"), test_ids=("t1", "t_bad", "t_overflow"), approved_test_ids=frozenset({"t1", "t_bad", "t_overflow"}), budget_cap=6, run_cell_fn=run_cell)
        self.assertEqual(mat.cell("c1", "t1").status, "PASS")
        self.assertEqual(mat.cell("c2", "t1").status, "FAIL")
        self.assertEqual(mat.discriminating_tests("c1", "c2"), ("t1",))
        self.assertEqual(mat.cell("c1", "t_bad").status, "MALFORMED_DIAGNOSTIC")
        self.assertFalse(mat.cell("c1", "t_bad").hard_rejects_candidate)
        self.assertEqual(mat.cell("c1", "t_overflow").status, "UNKNOWN")

        # T078: Independent counterexample holds green subject; localized repair produces new verified subject!
        anc = SearchAncestryStore(self.root / "rep_anc.sqlite")
        ev = EvidenceLedger(self.journal, self.proj)
        orig_subj = self.blobs.seal(self.blobs.stage(b"subj-v1"))
        anc.record_candidate(CandidateNode("c1", "task-1", "p1", orig_subj, "fam-A", (), (), True, True, {}))
        rep = reproduce_and_repair(
            task="task-1", candidate_id="c1", diagnostic_id="diag-cx1", criterion="c1",
            counterexample_bytes=b"edge-input-zero", ancestry=anc, evidence=ev, blob_store=self.blobs,
            reproduce_fn=lambda _s, _cx: True,
            repair_fn=lambda _orig, _cx: (b"patch-v2", b"subj-v2-fixed"),
            verify_full_final_plan_fn=lambda s_dig: s_dig != orig_subj,
            candidate_author_ids=frozenset({"solver-1"}),
        )
        self.assertTrue(rep.original_held)
        self.assertTrue(rep.reproduced_contradiction)
        self.assertTrue(rep.final_plan_verified)
        self.assertNotEqual(rep.repaired_candidate.subject_digest, orig_subj)
        self.assertEqual(anc.get_incumbent("task-1").candidate_id, rep.repaired_candidate.candidate_id)
        anc.close()

    def test_t079_t080_t081_modes_confirmation_ledger_and_extreme_saturation(self) -> None:
        anc = SearchAncestryStore(self.root / "mode_anc.sqlite")
        # Candidate failing mandatory gate has fastest latency -> MUST be excluded!
        anc.record_candidate(CandidateNode("c-bad", "task-1", "pb", "sb", "fam-X", (), (), False, False, {"latency_ms": 1.0}))
        anc.record_candidate(CandidateNode("c1", "task-1", "p1", "s1", "fam-A", (), (), True, True, {"latency_ms": 50.0}))

        std = evaluate_quality_mode(task="task-1", mode="standard", ancestry=anc)
        self.assertEqual(std.status, "SELECTED")
        self.assertEqual(std.selected_candidate_id, "c1")

        # High mode holds with only 1 verified approach.
        hi_hold = evaluate_quality_mode(task="task-1", mode="high", ancestry=anc, min_distinct_for_high=2)
        self.assertEqual(hi_hold.status, "HOLD_INSUFFICIENT_ALTERNATIVES")

        # Add tied independent verified approach -> REASONED_TIE.
        anc.record_candidate(CandidateNode("c2", "task-1", "p2", "s2", "fam-B", (), (), True, True, {"latency_ms": 50.0}))
        hi_tie = evaluate_quality_mode(task="task-1", mode="high", ancestry=anc, min_distinct_for_high=2)
        self.assertEqual(hi_tie.status, "REASONED_TIE")

        # Add strictly faster independent verified approach -> SELECTED deterministically.
        anc.record_candidate(CandidateNode("c3", "task-1", "p3", "s3", "fam-C", (), (), True, True, {"latency_ms": 20.0}))
        hi_win = evaluate_quality_mode(task="task-1", mode="high", ancestry=anc, min_distinct_for_high=2)
        self.assertEqual(hi_win.status, "SELECTED")
        self.assertEqual(hi_win.selected_candidate_id, "c3")
        anc.close()

        # T080: Fixed-seed all-null dataset repeated-look ledger; spent & aborted looks survive restart!
        ledger = ConfirmationLedger(self.journal)
        design = ConfirmationDesign("des-1", "c3", "c1", "speedup", minimum_useful_effect=0.05, alpha=0.05, max_looks=3, workload_id="wl-1")
        ledger.register_design(design, operation_key="reg-des-1")

        rng = random.Random(42)
        null_diffs = [rng.gauss(0.0, 0.02) for _ in range(30)]
        l1 = ledger.consume_look(design_id="des-1", paired_differences=null_diffs, operation_key="look-1")
        self.assertEqual(l1.decision, "CONTINUE")
        l2 = ledger.consume_look(design_id="des-1", paired_differences=None, operation_key="look-2", aborted=True)
        self.assertEqual(l2.decision, "ABORTED")

        # After restart (new ConfirmationLedger reading same journal), 2 looks remain consumed!
        restarted_ledger = ConfirmationLedger(self.journal)
        self.assertEqual(restarted_ledger.consumed_looks("des-1"), 2)
        l3 = restarted_ledger.consume_look(design_id="des-1", paired_differences=null_diffs, operation_key="look-3")
        self.assertEqual(l3.decision, "STOP_NO_GAIN")
        with self.assertRaises(LookBudgetExhaustedError):
            restarted_ledger.consume_look(design_id="des-1", paired_differences=null_diffs, operation_key="look-4")

        # T081: Extreme mode challenges improvement, resets saturation on incumbent change, rejects underpowered waves, emits QUALITY_SHORTFALL on expiry.
        waves = [
            ChallengeWave("w1", "latency", "c1", novel=True, powered=True, statistical_power=0.85, material_improvement_confirmed=True, new_incumbent_id="c2"),
            ChallengeWave("w2", "latency", "c2", novel=False, powered=True, statistical_power=0.9, material_improvement_confirmed=False),  # repeated -> 0 credit
            ChallengeWave("w3", "memory", "c2", novel=True, powered=False, statistical_power=0.4, material_improvement_confirmed=False),  # underpowered -> 0 credit
            ChallengeWave("w4", "latency", "c2", novel=True, powered=True, statistical_power=0.85, material_improvement_confirmed=False),
        ]
        shortfall = evaluate_extreme_mode(
            initial_incumbent_id="c1", applicable_axes=("latency", "memory"), waves=waves,
            required_powered_no_gain_waves=2, residual_risk_reviewer_approved=True, expired=True,
        )
        self.assertEqual(shortfall.status, "QUALITY_SHORTFALL")
        self.assertEqual(shortfall.incumbent_id, "c2")
        self.assertEqual(shortfall.missing_axes, ("memory",))
        self.assertEqual(shortfall.powered_no_gain_waves_for_incumbent, 1)

        waves.append(ChallengeWave("w5", "memory", "c2", novel=True, powered=True, statistical_power=0.85, material_improvement_confirmed=False))
        sat = evaluate_extreme_mode(
            initial_incumbent_id="c1", applicable_axes=("latency", "memory"), waves=waves,
            required_powered_no_gain_waves=2, residual_risk_reviewer_approved=True,
        )
        self.assertEqual(sat.status, "EXTREME_SATURATED")

    def test_t082_t083_t084_bundle_archive_reopen_and_family_clustered_comparison(self) -> None:
        # T082/T083: Local winners (a1, b1) disagree on shared interface; archived pair (a2, b2) succeeds!
        arch = BundleArchive()
        arch.add_edge("modA", "modB", "iface-v2")
        arch.register_candidate(ModuleCandidate("modA", "a1", 1, "v1", b"patch-a1"))
        arch.register_candidate(ModuleCandidate("modB", "b1", 1, "v2", b"patch-b1"))
        arch.register_candidate(ModuleCandidate("modA", "a2", 2, "v2", b"patch-a2"), pruned_reason="local_rank_2")
        arch.register_candidate(ModuleCandidate("modB", "b2", 2, "v1", b"patch-b2"), pruned_reason="local_rank_2")

        def joint_check(combo: dict[str, ModuleCandidate], _glue: bytes) -> bool:
            return combo["modA"].interface_signature == combo["modB"].interface_signature

        # Tight budget reports unexplored combinations explicitly.
        tight = BundleArchive()
        tight.register_candidate(ModuleCandidate("modA", "a1", 1, "v1", b"pa1"))
        tight.register_candidate(ModuleCandidate("modB", "b1", 1, "v2", b"pb1"))
        tight.register_candidate(ModuleCandidate("modA", "a2", 2, "v2", b"pa2"), pruned_reason="local_rank_2")
        res_tight = tight.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"glue", budget=1, verify_joint_fn=joint_check)
        self.assertEqual(res_tight.status, "BUDGET_EXHAUSTED_UNEXPLORED")
        self.assertTrue(len(res_tight.unexplored_combinations) >= 1)

        # Sufficient budget reopens archive and verifies compatible pair!
        res_ok = arch.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"glue", budget=6, verify_joint_fn=joint_check)
        # T083: a bare author-side joint check (no trust custodian) is compatibility evidence, never independent verification.
        self.assertEqual(res_ok.status, "NOT_INDEPENDENTLY_VERIFIED")
        self.assertIn("a2", res_ok.reopened_candidates)
        self.assertFalse(res_ok.bundle.verified)

        # T084: Family-clustered matched comparison.
        obs = [
            TaskRunObservation("t1", "fam1", "single_attempt", True, True, False, "none", 0, 1, 1.0),
            TaskRunObservation("t2", "fam1", "single_attempt", False, False, False, "model", 1, 1, 1.0),
            TaskRunObservation("t3", "fam2", "single_attempt", False, False, True, "infrastructure", 0, 1, 1.0),
            TaskRunObservation("t1", "fam1", "search", True, True, False, "none", 0, 3, 3.0),
            TaskRunObservation("t2", "fam1", "search", True, True, False, "none", 0, 3, 3.0),
            TaskRunObservation("t3", "fam2", "search", False, True, False, "test", 1, 3, 3.0),
        ]
        comp = compare_search_arms(obs)
        self.assertEqual(comp["search"].family_count, 2)
        self.assertGreater(comp["search"].any_correct_rate, comp["single_attempt"].any_correct_rate)
        self.assertEqual(comp["single_attempt"].failure_counts["infrastructure"], 1)
        self.assertEqual(comp["search"].total_resource_cost, 9.0)


if __name__ == "__main__":
    unittest.main()
