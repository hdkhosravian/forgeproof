"""Audit regression tests for T085-T097 (S6 learning + operations), incl. AT-L1 and AT-L2 coverage."""
from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.evaluation.custody import BenchmarkCase, CustodySplitManifest, SplitLeakageError
from forgeproof.evaluation.paired import PairedArmObservation, evaluate_paired_arms
from forgeproof.evaluation.protocol import (
    FrozenPromotionProtocol,
    PromotionProtocolManager,
    ProtocolViolationError,
)
from forgeproof.evaluation.queries import EvaluationQueryCustodian, QueryBudgetExhaustedError
from forgeproof.lab.export import IsolatedSkillLibrary, TraceRecord, export_allowlisted_traces
from forgeproof.lab.mapping import TaskInput
from forgeproof.lab.proposer import (
    LocalOfflineTaskAdapter,
    propose_skill_with_offline_adapter,
    simulate_harness2_schedule,
)
from forgeproof.lab.skills import DeclarativeSkill, skill_activates, validate_skill_composition
from forgeproof.ops.capacity import CapacityController
from forgeproof.ops.drills import run_operational_drills
from forgeproof.ops.packaging import PackageManifest, host_matches_os_target, verify_os_package_lifecycle
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry, ReleaseRegistryError
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import ErasedDataError, PinAndErasureManager

REPO = Path(__file__).resolve().parents[1]


def _skill(skill_id: str, body: str = "body", **kw) -> DeclarativeSkill:
    return DeclarativeSkill(skill_id, "1", "src-rev-7", "py", kw.pop("trigger", "x"), (), body, **kw)


class AuditT085T097Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log", self.root / "w" / "hw.json", self.blobs,
            domain_id="audit-t085", clock=lambda: 1000.0,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ---- T085 / T086 / T087 -------------------------------------------------------------------------
    def test_t085_unknown_acl_and_metadata_leaks_excluded_and_library_deep_isolated(self) -> None:
        traces = [
            TraceRecord("t-noacl", "s1", "py", frozenset(), None, "no declared view"),
            TraceRecord("t-meta", "DUMMY_SECRET_ABC", "py", frozenset({"vA"}), None, "clean"),
            TraceRecord("t-label", "s2", "py", frozenset({"vA"}), "ORACLE-9", "clean", provenance_view_id="view-ORACLE-9"),
            TraceRecord("t-ok", "s3", "py", frozenset({"vA"}), "ORACLE-9", "clean"),
        ]
        exported, excluded = export_allowlisted_traces(traces, allowed_views=frozenset({"vA"}), revoked_sources=frozenset())
        self.assertEqual([e.trace_id for e in exported], ["t-ok"])
        self.assertEqual(
            dict(excluded),
            {"t-noacl": "acl_mismatch", "t-meta": "credential_material_excluded", "t-label": "hidden_label_leakage"},
        )
        lib = IsolatedSkillLibrary()
        payload = {"nested": {"k": 1}}
        lib.put(run_id="r1", domain="d", skill_name="s", payload=payload)
        payload["nested"]["k"] = 99
        lib.get(run_id="r1", domain="d", skill_name="s")["nested"]["k"] = 77
        self.assertEqual(lib.get(run_id="r1", domain="d", skill_name="s")["nested"]["k"], 1)
        self.assertIsNone(lib.get(run_id="r2", domain="d", skill_name="s"))

    def test_t086_dual_mode_observed_counts_match_7k_6k_and_run_ids_are_validated(self) -> None:
        tasks = [
            TaskInput("a-1", "acct", "sum 1", {"l.csv": b"1\n"}),
            TaskInput("a-2", "acct", "sum 2", {"l.csv": b"2\n"}),
        ]
        adapter = LocalOfflineTaskAdapter(self.root / "lab", tasks)

        def editor(stage_id, traces, prev):
            sk = _skill("g", f"guard {stage_id}", trigger=r"l\.csv", supported_models=frozenset({"haiku"}))
            return sk, {"retry_calls": 0, "selection_calls": 1, "reflection_calls": 0}

        art = propose_skill_with_offline_adapter(
            run_id="dual-1", adapter=adapter, editor_fn=editor, model_profile="haiku",
            immutable_policy_text="policy", token_budget=5000, mode="shared_base_dual",
        )
        k = 2
        self.assertEqual(art.planned.planned_solver_executions, 7 * k)
        self.assertEqual(art.observed.solver_executions, 7 * k)
        self.assertEqual(len(set(art.observed.executed_run_ids)), 7 * k)  # no silent duplicate
        self.assertEqual(art.observed.editor_stages, 6 * k)
        self.assertEqual(art.observed.selection_calls, 6 * k)
        self.assertEqual(adapter.execution_count, 7 * k)
        for bad in ("a:b", "", "x/../y"):
            with self.assertRaises(ValueError):
                simulate_harness2_schedule(run_id=bad, mode="single_mode", k_tasks=1)

    def test_t087_activation_negative_scope_only_conflict_duplicate_ids_and_source_versions(self) -> None:
        sk = DeclarativeSkill("s", "1", "src-rev-7", "py", r"sqlite\s+lock", ("postgres lock",), "use WAL",
                              supported_models=frozenset({"m-A", "m-B"}))
        self.assertTrue(skill_activates(sk, "got sqlite lock"))
        self.assertFalse(skill_activates(sk, "postgres lock"))
        a, b = _skill("a", supported_models=frozenset({"m-A", "m-B"})), _skill("b", supported_models=frozenset({"m-A", "m-B"}))
        fn = lambda _s, scope: ["x"] if scope == "m-B" else []
        ok = validate_skill_composition([a, b], immutable_policy_text="p", model_scope="m-A", token_budget=999, joint_fixture_check_fn=fn)
        bad = validate_skill_composition([a, b], immutable_policy_text="p", model_scope="m-B", token_budget=999, joint_fixture_check_fn=fn)
        self.assertTrue(ok.valid)
        self.assertEqual(ok.skill_source_versions, (("a", "src-rev-7"), ("b", "src-rev-7")))
        self.assertEqual(bad.quarantined_scopes, ("m-B",))
        dup = validate_skill_composition(
            [a, _skill("a", "other body", supported_models=frozenset({"m-A", "m-B"}))],
            immutable_policy_text="p", model_scope="m-A", token_budget=999,
        )
        self.assertFalse(dup.valid)
        self.assertIn("duplicate_skill_id:a", dup.conflicts)
        # Token budget is independent of the char cap and counts the immutable policy.
        tight = validate_skill_composition([a], immutable_policy_text="p" * 4000, model_scope="m-A", token_budget=10)
        self.assertFalse(tight.valid)
        self.assertTrue(tight.immutable_policy_preserved)

    # ---- T088 / T089 / T090 -------------------------------------------------------------------------
    def test_t088_siblings_through_shared_external_ancestor_leak_and_artifacts_filtered(self) -> None:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fd", "fp1", "external-root", 100, "dev"),
                BenchmarkCase("s1", "fs", "fp2", "external-root", 200, "sealed_final"),
            ])
        m = CustodySplitManifest([
            BenchmarkCase("d1", "fd", "fp1", None, 100, "dev"),
            BenchmarkCase("r1", "fr", "fp2", None, 150, "restricted_promotion"),
            BenchmarkCase("s1", "fs", "fp3", None, 200, "sealed_final"),
        ])
        allowed, denied = m.filter_optimizer_artifacts(
            {"index-d": "d1", "trace-s": "s1", "example-r": "r1", "trace-unknown": "zz"}
        )
        self.assertEqual(allowed, ("index-d",))
        self.assertEqual(denied, ("example-r", "trace-s", "trace-unknown"))

    def test_t089_custody_bound_to_holdout_and_parallel_race_charges_at_most_cap(self) -> None:
        calls: list[str] = []
        cap = 2
        cust = EvaluationQueryCustodian(
            self.journal, holdout_limits={"final": cap}, authorized_custodians=frozenset({"cust"}),
            holdout_custody={"final": "sealed_final"},
        )
        barrier = threading.Barrier(6)
        outcomes: list[object] = []
        lock = threading.Lock()

        def racer(i: int) -> None:
            barrier.wait()
            try:
                q = cust.admit_query(
                    holdout_id="final", campaign_id=f"c{i}", variant_label=f"renamed-{i}",
                    contender_spec={"same": "spec"}, operation_key=f"op-{i}",
                    evaluate_fn=lambda _s, i=i: calls.append(str(i)) or {"score": 1, "log": "sealed"},
                    caller="optimizer", sealed_final=False,  # caller tries to downgrade custody
                )
                with lock:
                    outcomes.append(q)
            except QueryBudgetExhaustedError:
                with lock:
                    outcomes.append("DENIED")

        threads = [threading.Thread(target=racer, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        admitted = [o for o in outcomes if o != "DENIED"]
        self.assertEqual(len(admitted), cap)
        self.assertEqual(len(calls), cap)  # evaluator ran at most the allowed number of times
        for q in admitted:
            self.assertEqual(q.output["status"], "SEALED_CUSTODY_ONLY")
            self.assertNotIn("log", q.output)
        restarted = EvaluationQueryCustodian(self.journal, holdout_limits={"final": cap}, authorized_custodians=frozenset({"cust"}))
        self.assertEqual(restarted.queries_used("final"), cap)
        with self.assertRaises(ValueError):
            EvaluationQueryCustodian(self.journal, holdout_limits={"a": 1}, authorized_custodians=frozenset(), holdout_custody={"b": "sealed_final"})

    def test_t090_confirmation_set_is_single_use_and_survives_restart(self) -> None:
        pm = PromotionProtocolManager(self.journal)
        proto = FrozenPromotionProtocol("p1", "set-1", "cand-1", 20, 0.05)
        out = pm.evaluate_final(proto, observed_family_count=4, observed_improvement=0.3, ci95_lower=0.1)
        self.assertEqual(out.status, "PROVISIONAL_SCOPED_ONLY")
        self.assertFalse(out.global_claim_allowed)
        # A revised challenger on the same confirmation data is a second look and is refused.
        with self.assertRaises(ProtocolViolationError):
            pm.evaluate_final(
                FrozenPromotionProtocol("p2", "set-1", "cand-2", 20, 0.05),
                observed_family_count=30, observed_improvement=0.4, ci95_lower=0.2,
            )
        restarted = PromotionProtocolManager(self.journal)
        with self.assertRaises(ProtocolViolationError):
            restarted.evaluate_final(
                FrozenPromotionProtocol("p1", "set-1", "cand-1", 20, 0.05),
                observed_family_count=30, observed_improvement=0.4, ci95_lower=0.2,
            )
        # A lost-ack retry of the identical look returns the recorded outcome instead of failing.
        replay = restarted.evaluate_final(proto, observed_family_count=4, observed_improvement=0.3, ci95_lower=0.1)
        self.assertEqual(replay, out)

    # ---- T091 / T092 --------------------------------------------------------------------------------
    def test_t091_cas_race_lost_ack_pins_proposals_and_rollback_history(self) -> None:
        mk = lambda rid, v: DeclarativeRelease(rid, v, "repo", "lab", "rev", f"dig-{rid}", "prof")
        reg_a, reg_b = ReleaseRegistry(self.journal), ReleaseRegistry(self.journal)
        self.assertEqual(reg_a.install_release(mk("r1", 1), expected_pointer_version=0, operation_key="i1"), 1)
        # Two registry instances race the same expected version: exactly one wins.
        barrier = threading.Barrier(2)
        results: list[str] = []

        def promote(reg: ReleaseRegistry, rid: str) -> None:
            barrier.wait()
            try:
                reg.install_release(mk(rid, 2), expected_pointer_version=1, operation_key=f"race-{rid}")
                results.append("OK")
            except ReleaseRegistryError:
                results.append("STALE")

        ts = [threading.Thread(target=promote, args=(reg_a, "r2a")), threading.Thread(target=promote, args=(reg_b, "r2b"))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sorted(results), ["OK", "STALE"])
        winner = reg_a.current_release("repo")
        self.assertIn(winner, ("r2a", "r2b"))
        self.assertEqual(reg_b.current_release("repo"), winner)  # other instance sees it without restart
        # Lost-ack retry of the winning install is idempotent rather than a stale-CAS error.
        self.assertEqual(reg_a.install_release(mk(winner, 2), expected_pointer_version=1, operation_key=f"race-{winner}"), 2)
        with self.assertRaises(ReleaseRegistryError):
            reg_a.install_release(mk("r1", 1), expected_pointer_version=2, operation_key="reinstall")  # id already installed
        # Pins are journaled: active task keeps its release across restart and re-pin does not move it.
        self.assertEqual(reg_a.pin_task("t-old", "repo"), winner)
        reg_a.install_release(mk("r3", 3), expected_pointer_version=2, operation_key="i3")
        self.assertEqual(ReleaseRegistry(self.journal).task_release("t-old"), winner)
        self.assertEqual(reg_a.pin_task("t-old", "repo"), winner)
        self.assertEqual(reg_a.pin_task("t-new", "repo"), "r3")
        # Rollback walks history once per install; it is idempotent per key and exhausts.
        self.assertEqual(reg_a.rollback_canary("repo", operation_key="rb1"), winner)
        self.assertEqual(reg_a.rollback_canary("repo", operation_key="rb1"), winner)
        self.assertEqual(reg_a.rollback_canary("repo", operation_key="rb2"), "r1")
        with self.assertRaises(ReleaseRegistryError):
            reg_a.rollback_canary("repo", operation_key="rb3")
        # Concurrent proposals are retained; conflicting content under one id is refused.
        reg_a.submit_proposal(mk("p-a", 4))
        reg_b.submit_proposal(mk("p-b", 4))
        self.assertTrue({"p-a", "p-b"} <= set(ReleaseRegistry(self.journal).proposals()))
        with self.assertRaises(ReleaseRegistryError):
            reg_b.submit_proposal(DeclarativeRelease("p-a", 4, "repo", "lab", "rev", "different", "prof"))

    def test_t092_registry_refuses_revoked_release_for_pin_rollback_and_active_reads(self) -> None:
        reg = ReleaseRegistry(self.journal)
        mk = lambda rid, v: DeclarativeRelease(rid, v, "repo", "lab", "rev", f"d-{rid}", "p")
        reg.install_release(mk("good", 1), expected_pointer_version=0, operation_key="i1")
        reg.install_release(mk("bad", 2), expected_pointer_version=1, operation_key="i2")
        reg.pin_task("active", "repo")
        self.assertEqual(reg.task_release("active"), "bad")
        self.journal.append("AUTHORITY_REVOKED", "bad", "revoke-bad",
                            {"scope_type": "release", "target_id": "bad", "reason": "conflict"})
        other = ReleaseRegistry(self.journal)  # another process/instance sees the revocation
        self.assertTrue(other.is_revoked("bad"))
        with self.assertRaises(ReleaseRegistryError):
            other.pin_task("queued", "repo")  # the next eligible task is not placed on a revoked release
        with self.assertRaises(ReleaseRegistryError):
            other.task_release("active")  # pinned task stops reading the revoked release
        with self.assertRaises(ReleaseRegistryError):
            other.install_release(mk("bad", 3), expected_pointer_version=2, operation_key="i3")
        self.journal.append("AUTHORITY_REVOKED", "good", "revoke-good",
                            {"scope_type": "release", "target_id": "good", "reason": "x"})
        with self.assertRaises(ReleaseRegistryError):
            other.rollback_canary("repo", operation_key="rb")  # cannot roll back onto a revoked release

    # ---- T093 (AT-L1, AT-L2) -------------------------------------------------------------------------
    @staticmethod
    def _arms(tid, fam, *, inc=False, ref=True, off=False, ref_review="ACCEPTED", inc_review="REJECTED",
              ref_used=True, off_used=False, ood=False, ref_arm_ood=False):
        o = PairedArmObservation
        return [
            o(tid, fam, "s", not ood, "incumbent", inc, inc_review, False, False, 1.0),
            o(tid, fam, "s", not ood, "refined", ref, ref_review, ref_used, False, 1.0),
            o(tid, fam, "s", not ood, "library_off", off, "REJECTED", off_used, False, 1.0),
        ]

    def test_at_l1_ood_stays_on_incumbent_no_live_update_and_candidate_needs_review_and_evidence(self) -> None:
        base = [x for i in range(4) for x in self._arms(f"t{i}", f"f{i}")]
        good = evaluate_paired_arms(base, tested_scope=("py",))
        self.assertTrue(good.promote_within_tested_scope)
        before = list(base)
        ood_ok = base + [PairedArmObservation("o1", "fo", "shifted", False, "incumbent", True, "ACCEPTED", False, False, 1.0)]
        ood_bad = base + [PairedArmObservation("o1", "fo", "shifted", False, "refined", True, "ACCEPTED", True, False, 1.0)]
        a_ok, a_bad = evaluate_paired_arms(ood_ok, tested_scope=("py",)), evaluate_paired_arms(ood_bad, tested_scope=("py",))
        self.assertEqual(a_ok.ood_policy_used, "safe_incumbent_default")
        self.assertTrue(a_ok.promote_within_tested_scope)
        self.assertFalse(a_bad.promote_within_tested_scope)
        self.assertIn("ood_work_not_on_incumbent:1", a_bad.reason)
        self.assertEqual(base, before)  # pure function: no live parameter update from the observations
        # A candidate cannot deploy without independent review or with small-sample evidence only.
        reg = ReleaseRegistry(self.journal)
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(DeclarativeRelease("cand", 1, "repo", "lab", "", "d", "p"), expected_pointer_version=0, operation_key="c1")
        self.assertIsNone(reg.current_release("repo"))
        out = PromotionProtocolManager().evaluate_final(
            FrozenPromotionProtocol("p", "set", "cand", 20, 0.05), observed_family_count=3, observed_improvement=0.5, ci95_lower=0.2
        )
        self.assertFalse(out.global_claim_allowed)
        # The simple incumbent baseline is reported on the same matched population.
        self.assertEqual(good.incumbent_pass_rate, 0.0)
        self.assertEqual(good.refined_pass_rate, 1.0)

    def test_at_l2_review_rejection_revert_and_censoring_are_separate_signals_without_imputation(self) -> None:
        obs = (
            self._arms("t-rej", "f1", ref=True, ref_review="REJECTED", inc_review="ACCEPTED", inc=True)
            + self._arms("t-rev", "f2", ref=True, ref_review="MERGED_THEN_REVERTED", inc_review="ACCEPTED")
            + self._arms("t-open", "f3", ref=True, ref_review="CENSORED_UNOBSERVED", inc_review="ACCEPTED")
            + self._arms("t-ok", "f4", ref=True, ref_review="ACCEPTED", inc_review="ACCEPTED")
        )
        a = evaluate_paired_arms(obs, tested_scope=("py",))
        self.assertEqual(a.refined_pass_rate, 1.0)  # test outcome is its own signal
        self.assertEqual(a.reverted_count, 1)
        self.assertEqual(a.censored_review_count, 1)
        self.assertEqual(a.observed_refined_review_count, 3)  # censored is neither success nor failure
        refined = dict(dict(a.review_outcomes_by_arm)["refined"])
        self.assertEqual(refined, {"REJECTED": 1, "MERGED_THEN_REVERTED": 1, "CENSORED_UNOBSERVED": 1, "ACCEPTED": 1})
        self.assertFalse(a.promote_within_tested_scope)
        self.assertIn("reverted_outcomes_present:1", a.reason)
        self.assertIn("refined_review_rejections_exceed_incumbent", a.reason)

    def test_t093_matched_control_validity_and_input_validation(self) -> None:
        base = [x for i in range(3) for x in self._arms(f"t{i}", f"f{i}", off_used=(i == 0))]
        a = evaluate_paired_arms(base, tested_scope=("py",))
        self.assertFalse(a.promote_within_tested_scope)
        self.assertIn("library_off_arm_used_skills:1", a.reason)
        with self.assertRaises(ValueError):
            evaluate_paired_arms(base, tested_scope=("py",), min_families=1)
        sloppy = self._arms("t9", "f9")
        sloppy[1] = PairedArmObservation("t9", "f9", "s", True, "refined", "False", "ACCEPTED", True, False, 1.0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            evaluate_paired_arms(sloppy, tested_scope=("py",))

    # ---- T094 -----------------------------------------------------------------------------------------
    def test_t094_restored_erased_source_also_purges_derived_trace_bytes(self) -> None:
        gc = PinAndErasureManager(self.journal, self.blobs)
        src = self.blobs.seal(self.blobs.stage(b"source"))
        trace = self.blobs.seal(self.blobs.stage(b"derived-trace"))
        gc.link_derived(src, trace)
        gc.link_derived(trace, "claim-1")
        gc.pin(trace, "pin-1")
        gc.erase(src, reason="erasure", operation_key="er")
        (self.blobs.blobs / src).write_bytes(b"source")  # old backup comes back
        purged = gc.replay_erasure_tombstones()
        self.assertEqual(set(purged), {src, trace})
        self.assertFalse((self.blobs.blobs / trace).exists())
        for d in (src, trace):
            with self.assertRaises(ErasedDataError):
                gc.read_with_erasure_check(d)
        self.assertTrue(gc.is_claim_held_by_erasure("claim-1"))
        # Erasure beats a pin during sweep; unrelated unpinned bytes are still collected.
        again = self.blobs.seal(self.blobs.stage(b"derived-trace"))
        self.assertEqual(again, trace)
        self.assertEqual(gc.sweep_unpinned([trace]).deleted_digests, (trace,))

    # ---- T095 -----------------------------------------------------------------------------------------
    def test_t095_cancelled_queued_work_never_launches_and_teardown_is_idempotent(self) -> None:
        cap = CapacityController(caps={"host": 3, "build": 1, "verifier": 1, "gateway": 1}, verifier_reserve=1)
        self.assertEqual(cap.acquire("build", "b1"), "ADMITTED")
        self.assertEqual(cap.acquire("build", "b2"), "QUEUED")
        self.assertIsNone(cap.release("build", "b2", latency_ms=1.0))  # cancel while queued
        self.assertEqual(cap.snapshot("build").queued, 0)
        self.assertIsNone(cap.release("build", "b1", latency_ms=7.0))  # frees quota, nothing to promote
        self.assertIsNone(cap.release("build", "b1", latency_ms=9999.0))  # double teardown: no phantom sample
        snap = cap.snapshot("build")
        self.assertEqual((snap.in_use, snap.p95_latency_ms), (0, 7.0))
        for bad in (float("nan"), -1.0, float("inf")):
            with self.assertRaises(ValueError):
                cap.release("build", "x", latency_ms=bad)

    def test_t095_threaded_acquire_never_exceeds_cap(self) -> None:
        cap = CapacityController(caps={"host": 4, "build": 3, "verifier": 1, "gateway": 1}, verifier_reserve=1)
        verdicts: list[str] = []
        barrier = threading.Barrier(16)

        def go(i: int) -> None:
            barrier.wait()
            verdicts.append(cap.acquire("build", f"w{i}"))

        ts = [threading.Thread(target=go, args=(i,)) for i in range(16)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(verdicts.count("ADMITTED"), 3)
        self.assertEqual(cap.snapshot("build").queued, 13)

    # ---- T096 -----------------------------------------------------------------------------------------
    def test_t096_drill_negative_controls_and_no_live_restore_claim(self) -> None:
        rep = run_operational_drills(self.root / "drill")
        self.assertTrue(rep.pre_compromise_witnessed_valid)
        self.assertTrue(rep.compromised_unwitnessed_blocked)
        self.assertTrue(rep.post_compromise_claim_blocked)
        self.assertTrue(rep.forged_witness_blocked)
        self.assertTrue(rep.erased_restored_blob_unavailable)
        self.assertTrue(rep.alias_drift_blocked)
        self.assertTrue(rep.alias_control_allowed)  # drill is sensitive: a matching model is not blocked
        self.assertFalse(rep.live_restore_exercised)  # in-process drill; must not claim live restore

    # ---- T097 -----------------------------------------------------------------------------------------
    def test_t097_lifecycle_reports_whether_host_matches_target_and_cli_refuses_to_qualify_other_os(self) -> None:
        v1, v2 = b"bin-1", b"bin-2"
        for target in ("ubuntu-24.04-amd64", "macos-arm64"):
            m1 = PackageManifest(target, "1", hashlib.sha256(v1).hexdigest(), "plug/v1", ".config/o.json", ".s")
            m2 = PackageManifest(target, "2", hashlib.sha256(v2).hexdigest(), "plug/v2", ".config/o.json", ".s")
            out = verify_os_package_lifecycle(
                sandbox_home=self.root / target, v1_manifest=m1, v2_manifest=m2,
                v1_binary_bytes=v1, v2_binary_bytes=v2, preexisting_user_settings={"k": "v"},
            )
            self.assertEqual(out.host_matches_target, host_matches_os_target(target))
            self.assertEqual(out.observed_system, platform.system())
        if not host_matches_os_target("macos-arm64"):
            proc = subprocess.run(
                [sys.executable, str(REPO / "scripts" / "forgeproof_ops.py"), "verify-packaging", "--os-target", "macos-arm64"],
                capture_output=True, text=True, cwd=REPO,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("NOT QUALIFIED", proc.stderr)


if __name__ == "__main__":
    unittest.main()
