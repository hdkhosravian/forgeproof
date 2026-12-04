"""Audit regressions for T074-T084 (S5 search, quality modes, confirmation design, comparison)."""
from __future__ import annotations

import math
import random
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.evaluation.comparison import TaskRunObservation, compare_search_arms, paired_arm_difference
from forgeproof.evaluation.confirmation import (
    ConfirmationDesign,
    ConfirmationLedger,
    DesignAlreadyDecidedError,
    LookBudgetExhaustedError,
    _compute_look_decision,
    _student_t_sf,
    obrien_fleming_critical_z,
)
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile
from forgeproof.gateway.roles import MultiRoleGateway, RoleBoundaryError
from forgeproof.search.ancestry import CandidateNode, SearchAncestryStore
from forgeproof.search.bundles import BundleArchive, ModuleCandidate
from forgeproof.search.extreme import ChallengeWave, evaluate_extreme_mode
from forgeproof.search.matrix import run_diagnostic_matrix
from forgeproof.search.modes import evaluate_quality_mode
from forgeproof.search.repair import reproduce_and_repair
from forgeproof.search.waves import WaveAdmissionController, canonical_failure_discriminator
from forgeproof.storage.blobs import BlobStore


def _node(cid, *, fam="f", parents=(), exp=(), ok=True, metrics=None, patch=None, subj=None, task="t"):
    return CandidateNode(cid, task, patch or f"p-{cid}", subj or f"s-{cid}", fam, tuple(parents), tuple(exp), ok, ok, metrics or {})


class AncestryAndModes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = SearchAncestryStore(self.root / "a.sqlite")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_candidate_id_reuse_with_different_content_is_rejected_and_invalidation_not_undone(self) -> None:
        self.store.record_candidate(_node("c1", fam="A"))
        with self.assertRaises(ValueError):
            self.store.record_candidate(_node("c1", fam="A", patch="other-patch"))
        self.assertEqual(self.store.get_candidate("c1").patch_digest, "p-c1")
        self.store.invalidate_incumbent("t", "c1")
        # Replaying the original (eligible) record must not resurrect an invalidated incumbent.
        self.store.record_candidate(_node("c1", fam="A"))
        self.assertIsNone(self.store.get_incumbent("t"))
        self.assertFalse(self.store.get_candidate("c1").eligible)

    def test_copied_subject_and_deep_ancestry_never_earn_independence(self) -> None:
        self.store.record_candidate(_node("a", fam="A", subj="same-subject"))
        self.store.record_candidate(_node("b", fam="B", subj="same-subject"))
        self.assertFalse(self.store.are_design_independent("a", "b"))
        prev = None
        for i in range(1200):  # would exceed the recursion limit with a recursive walk
            self.store.record_candidate(_node(f"d{i}", fam=f"F{i}", parents=(prev,) if prev else ()))
            prev = f"d{i}"
        self.store.record_candidate(_node("leaf", fam="L", parents=("d0",)))
        self.assertFalse(self.store.are_design_independent("d1199", "leaf"))
        self.assertTrue(self.store.are_design_independent("a", "leaf"))

    def test_high_mode_priority_survives_noise_single_candidate_and_copies(self) -> None:
        # latency differs only inside the tolerance, so the second configured metric must decide.
        self.store.record_candidate(_node("x", fam="X", metrics={"latency_ms": 100.0, "complexity": 5.0}))
        self.store.record_candidate(_node("y", fam="Y", metrics={"latency_ms": 100.0000001, "complexity": 1.0}))
        out = evaluate_quality_mode(task="t", mode="high", ancestry=self.store)
        self.assertEqual((out.status, out.selected_candidate_id), ("SELECTED", "y"))
        # Insertion order does not change the ranking.
        other = SearchAncestryStore(self.root / "b.sqlite")
        try:
            other.record_candidate(_node("y", fam="Y", metrics={"latency_ms": 100.0000001, "complexity": 1.0}))
            other.record_candidate(_node("x", fam="X", metrics={"latency_ms": 100.0, "complexity": 5.0}))
            self.assertEqual(evaluate_quality_mode(task="t", mode="high", ancestry=other).ranked_candidate_ids, out.ranked_candidate_ids)
        finally:
            other.close()
        single = SearchAncestryStore(self.root / "c.sqlite")
        try:
            single.record_candidate(_node("only", metrics={"latency_ms": 3.0}))
            one = evaluate_quality_mode(task="t", mode="high", ancestry=single, min_distinct_for_high=1)
            self.assertEqual((one.status, one.selected_candidate_id), ("SELECTED", "only"))
            single.record_candidate(_node("copy", fam="Z", patch="p-only", subj="s-copy", metrics={"latency_ms": 3.0}))
            copies = evaluate_quality_mode(task="t", mode="high", ancestry=single, min_distinct_for_high=1)
            self.assertEqual(copies.status, "SELECTED")  # an exact copy is not a tied alternative
            with self.assertRaises(ValueError):
                evaluate_quality_mode(task="t", mode="high", ancestry=single, min_distinct_for_high=0)
        finally:
            single.close()


class WavesRolesMatrixRepair(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log", self.root / "w" / "hw.json", self.blobs, domain_id="fix-search", clock=lambda: 1000.0
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED", "task-1", "admit:task-1",
            {"repository": "r", "principal": "o", "release": "rel", "epoch_id": "ep-1", "deadline": 5000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.proj.replay()

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_discriminator_ignores_long_hashes_and_uuids_and_budget_exhaustion_holds_with_reason(self) -> None:
        a = canonical_failure_discriminator("c1", "E", "f.py:1", "boom " + "ab" * 64 + " id 123e4567-e89b-12d3-a456-426614174000")
        b = canonical_failure_discriminator("c1", "E", "f.py:1", "boom " + "cd" * 64 + " id 00000000-1111-2222-3333-444444444444")
        self.assertEqual(a, b)
        self.assertNotEqual(a, canonical_failure_discriminator("c1", "E", "f.py:2", "boom"))
        waves = WaveAdmissionController(self.journal, self.proj, ReservationLedger(self.journal, self.proj, pool_limits={"waves": 1}))
        kw = dict(task="task-1", epoch_id="ep-1", incarnation=1, budget_pool="waves", budget_amount=1, criterion="c1", error_class="E")
        first = waves.admit_wave(wave_id="w1", hypothesis_label="h", failure_location="a:1", failure_trace="x1", operation_key="o1", **kw)
        self.assertTrue(first.admitted)
        held = waves.admit_wave(wave_id="w2", hypothesis_label="h2", failure_location="b:2", failure_trace="y2", operation_key="o2", **kw)
        self.assertFalse(held.admitted)
        self.assertEqual(held.novelty_credit, 0)
        self.assertIn("budget_exhausted", held.reason)

    def _gateway(self, roles: frozenset[str], max_units: int = 3) -> MultiRoleGateway:
        broker = ProfileBroker(allowlisted_profiles={"p"}, clock=lambda: 1.0)
        broker.register_profile(
            RouteProfile("p", "v1", "https://api", "r1", "broker_api_key", "haiku", "claude-haiku-4-5", None, 1000, frozenset({"text"}),
                         True, True, "u", max_units, frozenset({"A"}), roles, "a" * 64),
            broker_credential_ref="vault:x",
        )
        return MultiRoleGateway(broker)

    def test_roles_are_individually_enabled_bounded_and_settled(self) -> None:
        gw = self._gateway(frozenset({"selector"}))
        with self.assertRaises(RouteAuthorizationError):
            gw.invoke_proposer(profile_id="p", compartments=frozenset({"A"}), prompt="x", handler=lambda _p: {"units": 1})
        with self.assertRaises(RouteAuthorizationError):
            gw.invoke_diagnostic_author(profile_id="p", compartments=frozenset({"A"}), spec_context="x", handler=lambda _p: {})
        self.assertEqual(gw.ledger, [])
        # Out-of-set selection is rejected but the billed call stays on the ledger.
        with self.assertRaises(RoleBoundaryError):
            gw.invoke_selector(profile_id="p", compartments=frozenset({"A"}), offered_candidate_ids=("c1",), eligible_candidate_ids=frozenset({"c1"}), handler=lambda _o: "c2")
        self.assertEqual(gw.ledger[-1].settlement, "APPLIED")
        with self.assertRaises(RoleBoundaryError):
            gw.invoke_selector(profile_id="p", compartments=frozenset({"A"}), offered_candidate_ids=("c1", "c1"), eligible_candidate_ids=frozenset({"c1"}), handler=lambda o: o[0])
        # Provider failure leaves the effect unknown and charges the full exposure cap.
        def boom(_o):
            raise TimeoutError("lost")
        with self.assertRaises(TimeoutError):
            gw.invoke_selector(profile_id="p", compartments=frozenset({"A"}), offered_candidate_ids=("c1",), eligible_candidate_ids=frozenset({"c1"}), handler=boom)
        self.assertEqual((gw.ledger[-1].settlement, gw.ledger[-1].units_charged), ("UNKNOWN_EFFECT", 3))

        full = self._gateway(frozenset({"proposer", "diagnostic_test_author"}))
        for bad in ({"units": 99}, {"units": -1}, {"units": True}, "not-a-dict"):
            with self.assertRaises(RoleBoundaryError):
                full.invoke_proposer(profile_id="p", compartments=frozenset({"A"}), prompt="x", handler=lambda _p, b=bad: b)
            self.assertEqual(full.ledger[-1].settlement, "UNKNOWN_EFFECT")
        ok = full.invoke_diagnostic_author(profile_id="p", compartments=frozenset({"A"}), spec_context="x", handler=lambda _p: {"tier": "T1", "units": 2})
        self.assertEqual((ok.output["tier"], ok.units_charged), ("T3_DIAGNOSTIC", 2))

    def test_matrix_infrastructure_failure_is_unknown_not_malformed_and_inputs_validated(self) -> None:
        def run(subj, tid):
            if tid == "t_infra":
                raise TimeoutError("guest lost")
            if tid == "t_bad":
                raise SyntaxError("bad test")
            return ("PASS" if subj != "c2" else "FAIL", "")
        m = run_diagnostic_matrix(candidates=("c1", "c2"), test_ids=("t1", "t_infra", "t_bad"), approved_test_ids=frozenset({"t1", "t_infra", "t_bad"}), budget_cap=9, run_cell_fn=run)
        self.assertEqual(m.cell("c1", "t_infra").status, "UNKNOWN")
        self.assertEqual(m.cell("c1", "t_bad").status, "MALFORMED_DIAGNOSTIC")
        self.assertEqual(m.discriminating_tests("c1", "c2"), ("t1",))
        for kw in (dict(candidates=("c1", "c1")), dict(candidates=("BASE",)), dict(test_ids=("t", "t")), dict(budget_cap=True)):
            args = dict(candidates=("c1",), test_ids=("t",), approved_test_ids=frozenset({"t"}), budget_cap=2, run_cell_fn=run)
            args.update(kw)
            with self.assertRaises(ValueError):
                run_diagnostic_matrix(**args)

    def test_repair_does_not_hold_on_spurious_diagnostic_and_does_not_inherit_metrics(self) -> None:
        anc = SearchAncestryStore(self.root / "r.sqlite")
        try:
            ev = EvidenceLedger(self.journal, self.proj)
            subj = self.blobs.seal(self.blobs.stage(b"subj-1"))
            anc.record_candidate(CandidateNode("c1", "task-1", "p1", subj, "A", (), ("e",), True, True, {"latency_ms": 5.0}))
            spurious = reproduce_and_repair(
                task="task-1", candidate_id="c1", diagnostic_id="d-spurious", criterion="c1", counterexample_bytes=b"x",
                ancestry=anc, evidence=ev, blob_store=self.blobs, reproduce_fn=lambda *_: False,
                repair_fn=lambda *_: (b"never", b"never"), verify_full_final_plan_fn=lambda _s: True,
                candidate_author_ids=frozenset({"solver-1"}),
            )
            self.assertFalse(spurious.original_held)
            self.assertEqual(anc.get_incumbent("task-1").candidate_id, "c1")
            real = reproduce_and_repair(
                task="task-1", candidate_id="c1", diagnostic_id="d-real", criterion="c1", counterexample_bytes=b"y",
                ancestry=anc, evidence=ev, blob_store=self.blobs, reproduce_fn=lambda *_: True,
                repair_fn=lambda *_: (b"patch2", b"subj-2"), verify_full_final_plan_fn=lambda _s: False,
                candidate_author_ids=frozenset({"solver-1"}),
            )
            self.assertTrue(real.original_held)
            self.assertFalse(real.final_plan_verified)
            self.assertIsNone(anc.get_incumbent("task-1"))  # failed repair is never promoted; green subject stays invalid
            self.assertEqual(real.repaired_candidate.metrics, {})
            self.assertFalse(anc.are_design_independent("c1", real.repaired_candidate.candidate_id))
            self.assertTrue(ev.frontier("task-1", subj).blocks_subject)
        finally:
            anc.close()


class ExtremeAndBundles(unittest.TestCase):
    def test_extreme_ignores_unresolved_improvement_off_axis_waves_and_self_review(self) -> None:
        def w(i, axis="latency", **kw):
            base = dict(novel=True, powered=True, statistical_power=0.9, material_improvement_confirmed=False)
            base.update(kw)
            return ChallengeWave(f"w{i}", axis, "c1", **base)
        waves = [w(1, material_improvement_confirmed=True), w(2, axis="unrelated"), w(3)]
        out = evaluate_extreme_mode(initial_incumbent_id="c1", applicable_axes=("latency",), waves=waves,
                                    required_powered_no_gain_waves=2, residual_risk_reviewer_approved=True, expired=True)
        self.assertEqual(out.powered_no_gain_waves_for_incumbent, 1)
        self.assertEqual(out.status, "QUALITY_SHORTFALL")
        full = [w(1), w(2)]
        kw = dict(initial_incumbent_id="c1", applicable_axes=("latency",), waves=full, required_powered_no_gain_waves=2,
                  residual_risk_reviewer_approved=True)
        self.assertEqual(evaluate_extreme_mode(**kw).status, "EXTREME_SATURATED")
        self_review = evaluate_extreme_mode(**kw, residual_risk_reviewer_id="alice", candidate_author_ids=frozenset({"alice"}), expired=True)
        self.assertEqual(self_review.status, "QUALITY_SHORTFALL")
        self.assertIn("residual_risk_reviewer_not_independent", self_review.reason)
        self.assertEqual(evaluate_extreme_mode(**kw, residual_risk_reviewer_id="bob", candidate_author_ids=frozenset({"alice"})).status, "EXTREME_SATURATED")

    def test_bundle_glue_fix_reverifies_budget_stop_keeps_archive_and_state_persists(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "arch.json"
            arch = BundleArchive(storage_path=path)
            arch.register_candidate(ModuleCandidate("A", "a1", 1, "v1", b"pa1"))
            arch.register_candidate(ModuleCandidate("A", "a2", 2, "v1", b"pa2"))
            arch.register_candidate(ModuleCandidate("B", "b1", 1, "v1", b"pb1"), pruned_reason="rank:2 scope=B")
            arch.register_candidate(ModuleCandidate("A", "a1", 1, "v1", b"pa1"))  # idempotent
            with self.assertRaises(ValueError):
                arch.register_candidate(ModuleCandidate("A", "a1", 1, "v1", b"DIFFERENT"))
            # B has only an archived candidate, so no local bundle exists yet; reopening is allowed.
            faulty = lambda combo, glue: glue == b"good-glue"
            r1 = arch.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"faulty-glue", budget=5, verify_joint_fn=faulty)
            self.assertEqual(r1.status, "NO_COMPATIBLE_BUNDLE")
            self.assertEqual(r1.evaluations_used, 2)
            # Corrected glue must re-verify the SAME candidate combinations instead of treating them as tried.
            r2 = arch.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"good-glue", budget=5, verify_joint_fn=faulty)
            self.assertEqual(r2.status, "NOT_INDEPENDENTLY_VERIFIED")  # bool check without a trust custodian (T083)
            self.assertFalse(r2.bundle.verified)
            # Exact glue and scoped prune reasons are durable.
            again = BundleArchive(storage_path=path)
            self.assertIn(r2.bundle.glue_digest, again.glue)
            self.assertEqual(again.glue[r2.bundle.glue_digest], b"good-glue")
            self.assertEqual([(p.candidate_id, p.scoped_reason) for p in again.prune_history], [("b1", "rank:2 scope=B")])

        tight = BundleArchive()
        for mod in ("A", "B"):
            tight.register_candidate(ModuleCandidate(mod, f"{mod}1", 1, "v", b"1"))
            tight.register_candidate(ModuleCandidate(mod, f"{mod}2", 2, "v", b"2"))
        tight.register_candidate(ModuleCandidate("A", "A3", 3, "v", b"3"), pruned_reason="late")
        out = tight.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"g", budget=1, verify_joint_fn=lambda *_: False)
        self.assertEqual(out.status, "BUDGET_EXHAUSTED_UNEXPLORED")
        self.assertEqual(out.reopened_candidates, ())  # no counterexample yet: archive stays archived
        self.assertEqual([c.candidate_id for c, _ in tight.archived["A"]], ["A3"])
        self.assertEqual(len(out.unexplored_combinations), 3)


class ConfirmationAndComparison(unittest.TestCase):
    def test_obrien_fleming_boundaries_match_published_lan_demets_values(self) -> None:
        # gsDesign sfLDOF, one-sided alpha 0.025, 5 equally spaced looks.
        for k, ref in enumerate((4.877, 3.357, 2.680, 2.290, 2.031), start=1):
            self.assertAlmostEqual(obrien_fleming_critical_z(0.025, k, 5), ref, delta=0.002)
        self.assertAlmostEqual(obrien_fleming_critical_z(0.025, 1, 1), 1.95996, delta=1e-4)
        # The old "z_alpha / sqrt(t)" boundary was anti-conservative at the final look.
        self.assertGreater(obrien_fleming_critical_z(0.05, 3, 3), 1.6449)
        with self.assertRaises(ValueError):
            obrien_fleming_critical_z(0.05, 1, 13)

    def test_student_t_tail_matches_known_quantiles(self) -> None:
        for t, df, p in ((2.045230, 29, 0.025), (1.0, 1, 0.25), (2.015048, 5, 0.05), (-2.015048, 5, 0.95)):
            self.assertAlmostEqual(_student_t_sf(t, df), p, delta=1e-5)
        self.assertAlmostEqual(_student_t_sf(0.5, 100), 0.30909, delta=1e-4)

    def test_all_null_repeated_looks_hold_familywise_error_at_small_and_moderate_n(self) -> None:
        design = ConfirmationDesign("d", "c", "i", "m", 0.0, 0.05, 3, "w")
        for ns in ((4, 8, 12), (30, 60, 90)):
            rng = random.Random(20261204)
            rejects = 0
            trials = 1500
            for _ in range(trials):
                data = [rng.gauss(0.0, 1.0) for _ in range(ns[-1])]
                for look, n in enumerate(ns, start=1):
                    if _compute_look_decision(design, look_idx=look, paired_differences=data[:n], aborted=False)[2] == "REJECT_NULL_CONFIRM_GAIN":
                        rejects += 1
                        break
            self.assertLessEqual(rejects / trials, 0.05 + 3 * math.sqrt(0.05 * 0.95 / trials), ns)
        # A real, large effect is still confirmed.
        rng = random.Random(7)
        shifted = [rng.gauss(1.5, 1.0) for _ in range(30)]
        self.assertEqual(_compute_look_decision(design, look_idx=3, paired_differences=shifted, aborted=False)[2], "REJECT_NULL_CONFIRM_GAIN")

    def test_design_immutable_representable_and_terminal_decision_stops_further_looks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            journal = AuthorityJournal(root / "j" / "a.log", root / "w" / "w.json", BlobStore(root / "b"), domain_id="conf", clock=lambda: 1.0)
            ledger = ConfirmationLedger(journal)
            design = ConfirmationDesign("des", "c", "i", "m", 0.0, 0.05, 3, "wl")
            ledger.register_design(design, operation_key="r1")
            ledger.register_design(design, operation_key="r1")  # idempotent retry
            with self.assertRaises(JournalConflictError):
                ledger.register_design(ConfirmationDesign("des", "c", "i", "m", 0.0, 0.2, 3, "wl"), operation_key="r2")
            for bad in (ConfirmationDesign("e1", "c", "i", "m", 0.0, 1e-7, 3, "wl"), ConfirmationDesign("e2", "c", "i", "m", 1e-7, 0.05, 3, "wl"),
                        ConfirmationDesign("e3", "c", "i", "m", 0.0, 0.05, 13, "wl")):
                with self.assertRaises(ValueError):
                    ledger.register_design(bad, operation_key=f"bad-{bad.design_id}")
            gain = [1.0 + 0.01 * i for i in range(30)]
            first = ledger.consume_look(design_id="des", paired_differences=gain, operation_key="l1")
            self.assertEqual(first.decision, "REJECT_NULL_CONFIRM_GAIN")
            with self.assertRaises(DesignAlreadyDecidedError):
                ConfirmationLedger(journal).consume_look(design_id="des", paired_differences=[-1.0] * 5 + [0.0] * 5, operation_key="l2")
            self.assertTrue(issubclass(DesignAlreadyDecidedError, LookBudgetExhaustedError))
            # The released look is still replayable after restart.
            self.assertEqual(ConfirmationLedger(journal).consume_look(design_id="des", paired_differences=gain, operation_key="l1").decision, first.decision)
            self.assertEqual(ConfirmationLedger(journal).consumed_looks("des"), 1)

    def test_comparison_single_family_uncertainty_flags_and_paired_difference(self) -> None:
        one_family = [
            TaskRunObservation("t1", "f", "single_attempt", True, True, False, "none", 0, 1, 1.0),
            TaskRunObservation("t1", "f", "search", True, True, False, "none", 0, 3, 3.0),
        ]
        rep = compare_search_arms(one_family)["search"]
        self.assertEqual(rep.selected_ci95, (0.0, 1.0))  # not estimable, not a zero-width interval
        for bad in ((True, False, False), (True, True, True)):
            with self.assertRaises(ValueError):
                compare_search_arms([TaskRunObservation("t1", "f", "search", *bad, "none", 0, 1, 1.0)])
        obs = []
        for i in range(6):
            fam = f"f{i % 3}"
            obs.append(TaskRunObservation(f"t{i}", fam, "single_attempt", i % 2 == 0, i % 2 == 0, False, "none", 0, 1, 1.0))
            obs.append(TaskRunObservation(f"t{i}", fam, "search", True, True, False, "none", 0, 4, 4.0))
        diff = paired_arm_difference(obs)
        self.assertEqual((diff.family_count, diff.task_count), (3, 6))
        self.assertAlmostEqual(diff.selected_correct_delta, 0.5, places=6)
        self.assertLessEqual(diff.selected_delta_ci95[0], 0.5)
        self.assertGreaterEqual(diff.selected_delta_ci95[1], 0.5)
        with self.assertRaises(ValueError):
            paired_arm_difference(obs[:-1])  # unmatched populations are refused, never imputed


if __name__ == "__main__":
    unittest.main()
