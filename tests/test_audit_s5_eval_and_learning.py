"""Focused regression tests for Section 5 audit findings (5.1–5.6: T006–T007, T080, T084–T090, T093)."""
from __future__ import annotations

import math
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.evaluation.comparison import TaskRunObservation, compare_search_arms
from forgeproof.evaluation.confirmation import (
    ConfirmationDesign,
    ConfirmationLedger,
    LookBudgetExhaustedError,
)
from forgeproof.evaluation.custody import BenchmarkCase, CustodySplitManifest, SplitLeakageError
from forgeproof.evaluation.paired import PairedArmObservation, evaluate_paired_arms
from forgeproof.evaluation.protocol import (
    FrozenPromotionProtocol,
    PromotionProtocolManager,
    ProtocolViolationError,
)
from forgeproof.evaluation.queries import (
    CustodyOutputDeniedError,
    EvaluationQueryCustodian,
    QueryReconciliationRequiredError,
)
from forgeproof.lab.export import IsolatedSkillLibrary, TraceRecord, export_allowlisted_traces
from forgeproof.lab.mapping import TaskInput
from forgeproof.lab.proposer import (
    LocalOfflineTaskAdapter,
    propose_skill_with_offline_adapter,
)
from forgeproof.lab.skills import (
    DeclarativeSkill,
    SkillValidationError,
    validate_skill_composition,
    validate_skill_schema,
)
from forgeproof.storage.blobs import BlobStore


class AuditSection5EvaluationAndLearningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="s5-audit",
            clock=lambda: 1000.0,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_5_1_confirmation_look_binds_observations_and_decision_across_restart(self) -> None:
        ledger = ConfirmationLedger(self.journal)
        design = ConfirmationDesign(
            design_id="des-one-look",
            contender_id="cand-1",
            incumbent_id="inc-1",
            metric_name="pass_rate",
            minimum_useful_effect=0.05,
            alpha=0.05,
            max_looks=1,
            workload_id="wl-frozen-1",
        )
        ledger.register_design(design, operation_key="reg-des-one")

        # Non-finite paired differences rejected before charging a look.
        with self.assertRaises(ValueError):
            ledger.consume_look(
                design_id="des-one-look",
                paired_differences=[0.1, float("nan"), 0.2],
                operation_key="look-bad-nan",
            )
        self.assertEqual(ledger.consumed_looks("des-one-look"), 0)

        null_diffs = [-0.01, 0.0, 0.01, -0.02, 0.02, 0.0]
        out1 = ledger.consume_look(
            design_id="des-one-look",
            paired_differences=null_diffs,
            operation_key="look-1",
        )
        self.assertEqual(out1.decision, "STOP_NO_GAIN")
        self.assertEqual(ledger.consumed_looks("des-one-look"), 1)

        # Mutated replay with favorable observations MUST conflict instead of flipping decision!
        with self.assertRaises(JournalConflictError):
            ledger.consume_look(
                design_id="des-one-look",
                paired_differences=[0.8, 0.9, 0.85, 0.95, 0.9, 0.88],
                operation_key="look-1",
            )

        # Restarted ledger: identical replay returns exact original decision; mutated replay still conflicts.
        restarted = ConfirmationLedger(self.journal)
        out1_replay = restarted.consume_look(
            design_id="des-one-look",
            paired_differences=null_diffs,
            operation_key="look-1",
        )
        self.assertEqual(out1_replay.decision, "STOP_NO_GAIN")
        self.assertEqual(out1_replay.observations_digest, out1.observations_digest)
        self.assertEqual(restarted.consumed_looks("des-one-look"), 1)

        with self.assertRaises(JournalConflictError):
            restarted.consume_look(
                design_id="des-one-look",
                paired_differences=[0.8, 0.9, 0.85, 0.95, 0.9, 0.88],
                operation_key="look-1",
            )
        with self.assertRaises(LookBudgetExhaustedError):
            restarted.consume_look(
                design_id="des-one-look",
                paired_differences=null_diffs,
                operation_key="look-2",
            )

    def test_5_2_holdout_query_never_double_executes_and_holds_interrupted_for_reconciliation(self) -> None:
        exec_calls = 0

        def evaluator(_spec: dict) -> dict:
            nonlocal exec_calls
            exec_calls += 1
            return {"score": 0.92, "secret_trace": "sealed-detail"}

        cust = EvaluationQueryCustodian(
            self.journal,
            holdout_limits={"sealed-h": 2},
            authorized_custodians=frozenset({"custodian-1"}),
        )
        q1 = cust.admit_query(
            holdout_id="sealed-h",
            campaign_id="camp-1",
            variant_label="v1",
            contender_spec={"skill": "s1"},
            operation_key="q-op-1",
            evaluate_fn=evaluator,
            caller="optimizer-bot",
            sealed_final=True,
        )
        self.assertEqual(exec_calls, 1)
        self.assertEqual(q1.output["status"], "SEALED_CUSTODY_ONLY")

        # Reopen custodian after restart -> replay returns persisted result under CURRENT custody policy with ZERO re-execution!
        cust_restarted = EvaluationQueryCustodian(
            self.journal,
            holdout_limits={"sealed-h": 2},
            authorized_custodians=frozenset({"custodian-1"}),
        )
        q1_replay_opt = cust_restarted.admit_query(
            holdout_id="sealed-h",
            campaign_id="camp-1",
            variant_label="v1",
            contender_spec={"skill": "s1"},
            operation_key="q-op-1",
            evaluate_fn=evaluator,
            caller="optimizer-bot",
            sealed_final=True,
        )
        self.assertEqual(exec_calls, 1)
        self.assertEqual(q1_replay_opt.output["status"], "SEALED_CUSTODY_ONLY")

        # Authorized custodian gets full persisted output without re-running evaluator.
        q1_replay_cust = cust_restarted.admit_query(
            holdout_id="sealed-h",
            campaign_id="camp-1",
            variant_label="v1",
            contender_spec={"skill": "s1"},
            operation_key="q-op-1",
            evaluate_fn=evaluator,
            caller="custodian-1",
            sealed_final=True,
        )
        self.assertEqual(exec_calls, 1)
        self.assertEqual(q1_replay_cust.output["secret_trace"], "sealed-detail")
        self.assertEqual(cust_restarted.read_output(q1.query_id, caller="custodian-1")["score"], 0.92)

        # Replaying with downgraded sealed_final=False MUST conflict!
        with self.assertRaises(JournalConflictError):
            cust_restarted.admit_query(
                holdout_id="sealed-h",
                campaign_id="camp-1",
                variant_label="v1",
                contender_spec={"skill": "s1"},
                operation_key="q-op-1",
                evaluate_fn=evaluator,
                caller="optimizer-bot",
                sealed_final=False,
            )

        # Interrupted evaluation (charged in journal, evaluator crashes before storing completion):
        # Retry after restart MUST NOT silently re-run evaluator; requires explicit custodian reconciliation!
        crash_calls = 0

        def crashing_eval(_spec: dict) -> dict:
            nonlocal crash_calls
            crash_calls += 1
            raise RuntimeError("simulated worker crash mid-eval")

        with self.assertRaises(RuntimeError):
            cust_restarted.admit_query(
                holdout_id="sealed-h",
                campaign_id="camp-2",
                variant_label="v2",
                contender_spec={"skill": "s2"},
                operation_key="q-op-2",
                evaluate_fn=crashing_eval,
                caller="custodian-1",
                sealed_final=True,
            )
        self.assertEqual(crash_calls, 1)

        cust_after_crash = EvaluationQueryCustodian(
            self.journal,
            holdout_limits={"sealed-h": 2},
            authorized_custodians=frozenset({"custodian-1"}),
        )
        with self.assertRaises(QueryReconciliationRequiredError):
            cust_after_crash.admit_query(
                holdout_id="sealed-h",
                campaign_id="camp-2",
                variant_label="v2",
                contender_spec={"skill": "s2"},
                operation_key="q-op-2",
                evaluate_fn=evaluator,
                caller="custodian-1",
                sealed_final=True,
            )
        self.assertEqual(exec_calls, 1)  # evaluator was NOT re-executed!

        # Non-custodian cannot reconcile; custodian can reconcile and then replay succeeds cleanly.
        with self.assertRaises(CustodyOutputDeniedError):
            cust_after_crash.reconcile_interrupted_query(
                "sealed-h:q2:camp-2", reconciled_output={"score": 0.5}, custodian="optimizer-bot"
            )
        cust_after_crash.reconcile_interrupted_query(
            "sealed-h:q2:camp-2", reconciled_output={"score": 0.55}, custodian="custodian-1"
        )
        q2_resolved = cust_after_crash.admit_query(
            holdout_id="sealed-h",
            campaign_id="camp-2",
            variant_label="v2",
            contender_spec={"skill": "s2"},
            operation_key="q-op-2",
            evaluate_fn=evaluator,
            caller="custodian-1",
            sealed_final=True,
        )
        self.assertEqual(q2_resolved.output["score"], 0.55)
        self.assertEqual(exec_calls, 1)

    def test_5_3_confirmation_retirement_survives_restart_and_invalid_stats_rejected(self) -> None:
        pm1 = PromotionProtocolManager(self.journal)
        proto = FrozenPromotionProtocol(
            protocol_id="proto-1",
            confirmation_set_id="confirm-set-99",
            frozen_finalist_id="cand-99",
            min_families_for_global_claim=10,
            min_useful_improvement=0.05,
        )

        # Reject NaN, +inf, -inf, invalid family count, and inverted CI bounds.
        for bad_kwargs in (
            {"observed_family_count": 20, "observed_improvement": float("nan"), "ci95_lower": 0.05},
            {"observed_family_count": 20, "observed_improvement": float("inf"), "ci95_lower": 0.10},
            {"observed_family_count": 20, "observed_improvement": 0.20, "ci95_lower": float("nan")},
            {"observed_family_count": 20, "observed_improvement": 0.20, "ci95_lower": float("inf")},
            {"observed_family_count": 20, "observed_improvement": 0.10, "ci95_lower": 0.25},
            {"observed_family_count": -1, "observed_improvement": 0.20, "ci95_lower": 0.10},
            {"observed_family_count": True, "observed_improvement": 0.20, "ci95_lower": 0.10},
        ):
            with self.assertRaises(ValueError):
                pm1.evaluate_final(proto, **bad_kwargs)

        # Informative failed final retires confirm-set-99 durably in the journal.
        out = pm1.evaluate_final(
            proto,
            observed_family_count=15,
            observed_improvement=0.01,
            ci95_lower=-0.03,
            informs_redesign_on_failure=True,
        )
        self.assertEqual(out.status, "FAILED_FINAL_RETIRED")
        self.assertTrue(pm1.is_retired("confirm-set-99"))

        # Fresh manager after restart still sees confirmation set retired and blocks reuse!
        pm2 = PromotionProtocolManager(self.journal)
        self.assertTrue(pm2.is_retired("confirm-set-99"))
        with self.assertRaises(ProtocolViolationError):
            pm2.evaluate_final(
                proto,
                observed_family_count=20,
                observed_improvement=0.25,
                ci95_lower=0.10,
            )

    def test_5_4_paired_promotion_and_search_comparison_population_and_uncertainty_guards(self) -> None:
        # 1) Single-family / all-censored / zero-skill-use run MUST NOT promote!
        one_task = [
            PairedArmObservation("t1", "f1", "s1", True, "incumbent", False, "CENSORED_UNOBSERVED", False, False, 1.0),
            PairedArmObservation("t1", "f1", "s1", True, "refined", True, "CENSORED_UNOBSERVED", False, False, 1.0),
            PairedArmObservation("t1", "f1", "s1", True, "library_off", False, "CENSORED_UNOBSERVED", False, False, 1.0),
        ]
        assess_one = evaluate_paired_arms(one_task, tested_scope=("python",))
        self.assertFalse(assess_one.promote_within_tested_scope)
        self.assertIn("insufficient_families", assess_one.reason)
        self.assertIn("insufficient_observed_reviews", assess_one.reason)
        self.assertIn("insufficient_skill_usage", assess_one.reason)

        # 2) Duplicate (arm, task_id) raises ValueError.
        with self.assertRaises(ValueError):
            evaluate_paired_arms(one_task + [one_task[0]], tested_scope=("python",))

        # 3) Incomplete arms (t2 missing from library_off) reported explicitly and blocks promotion!
        incomplete = [
            PairedArmObservation("t1", "f1", "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t1", "f1", "s1", True, "refined", True, "ACCEPTED", True, False, 1.0),
            PairedArmObservation("t1", "f1", "s1", True, "library_off", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t2", "f2", "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t2", "f2", "s1", True, "refined", True, "ACCEPTED", True, False, 1.0),
        ]
        assess_inc = evaluate_paired_arms(incomplete, tested_scope=("python",))
        self.assertFalse(assess_inc.promote_within_tested_scope)
        self.assertEqual(assess_inc.missing_run_count, 1)
        self.assertIn("incomplete_arm_coverage", assess_inc.reason)

        # 4) Genuine multi-family improvement with observed reviews, skill uses, controlled cost, positive CI promotes!
        genuine: list[PairedArmObservation] = []
        for idx in range(4):
            tid = f"t{idx}"
            fid = f"f{idx}"
            genuine.extend([
                PairedArmObservation(tid, fid, "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
                PairedArmObservation(tid, fid, "s1", True, "refined", True, "ACCEPTED", True, False, 1.2),
                PairedArmObservation(tid, fid, "s1", True, "library_off", False, "REJECTED", False, False, 1.1),
            ])
        assess_ok = evaluate_paired_arms(
            genuine,
            tested_scope=("python",),
            expected_task_ids={"t0", "t1", "t2", "t3"},
            min_ci95_lower=0.1,
            max_cost_ratio=1.5,
        )
        self.assertTrue(assess_ok.promote_within_tested_scope)
        self.assertEqual(assess_ok.family_count, 4)
        self.assertGreater(assess_ok.incumbent_gain_ci95[0], 0.5)
        self.assertLessEqual(assess_ok.cost_ratio, 1.5)

        # 5) compare_search_arms rejects duplicates and unmatched arm populations!
        obs_unmatched = [
            TaskRunObservation("t1", "f1", "single_attempt", True, True, False, "none", 0, 1, 1.0),
            TaskRunObservation("t2", "f2", "single_attempt", False, False, False, "model", 0, 1, 1.0),
            TaskRunObservation("t1", "f1", "search", True, True, False, "none", 0, 3, 3.0),
        ]
        with self.assertRaises(ValueError):
            compare_search_arms(obs_unmatched)
        with self.assertRaises(ValueError):
            compare_search_arms([obs_unmatched[0], obs_unmatched[0]])

    def test_5_5_scoped_proposal_via_offline_adapter_separates_planned_and_observed_counts(self) -> None:
        tasks = [
            TaskInput("acct-1", "accounting", "sum ledger 1", {"ledger.csv": b"amount\n10.00\n5.50\n"}),
            TaskInput("acct-2", "accounting", "sum ledger 2", {"ledger.csv": b"amount\n20.00\n-3.25\n"}),
        ]
        adapter = LocalOfflineTaskAdapter(self.root / "lab", tasks)
        library = IsolatedSkillLibrary()

        def editor(stage_id: str, traces: list[dict[str, str]], prev: DeclarativeSkill | None):
            body = f"Always verify decimal sum from ledger.csv ({len(traces)} traces seen at {stage_id})."
            skill = DeclarativeSkill(
                skill_id="acct_decimal_guard",
                version="1.0.0",
                source_version="rev-1",
                domain="accounting",
                trigger_pattern=r"ledger\.csv",
                negative_examples=("yaml config error",),
                body_text=body,
                supported_models=frozenset({"haiku-4.5"}),
            )
            counts = {"retry_calls": 1 if stage_id.endswith(":0") else 0, "selection_calls": 1, "reflection_calls": 1}
            return skill, counts

        artifact = propose_skill_with_offline_adapter(
            run_id="prop-run-1",
            adapter=adapter,
            editor_fn=editor,
            model_profile="haiku-4.5",
            immutable_policy_text="Immutable verification policy",
            token_budget=5000,
            mode="single_mode",
            library=library,
        )
        self.assertTrue(artifact.composition_result.valid)
        self.assertTrue(artifact.library_stored)
        # Planned and observed counts are tracked separately and match the actual single_mode 4k / 3k execution!
        self.assertEqual(artifact.planned.planned_solver_executions, 8)
        self.assertEqual(artifact.observed.solver_executions, 8)
        self.assertEqual(adapter.execution_count, 8)
        self.assertEqual(artifact.planned.planned_improvement_stages, 6)
        self.assertEqual(artifact.observed.editor_stages, 6)
        self.assertEqual(artifact.observed.retry_calls, 2)
        self.assertEqual(artifact.observed.selection_calls, 6)
        self.assertEqual(artifact.observed.reflection_calls, 6)
        self.assertEqual(len(artifact.source_view_digest), 64)
        self.assertEqual(len(artifact.skill_digest), 64)

        stored = library.get(run_id="prop-run-1", domain="accounting", skill_name="acct_decimal_guard")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["skill_digest"], artifact.skill_digest)
        self.assertEqual(stored["source_view_digest"], artifact.source_view_digest)
        self.assertEqual(stored["model_profile"], "haiku-4.5")

    def test_5_6_skill_negative_examples_model_scope_structured_export_and_all_split_pairs(self) -> None:
        # 1) Skill whose trigger matches its own negative example is rejected!
        bad_neg_skill = DeclarativeSkill(
            skill_id="bad-neg",
            version="1.0",
            source_version="rev-1",
            domain="py",
            trigger_pattern=r"error",
            negative_examples=("postgres error",),
            body_text="handle errors",
            supported_models=frozenset({"haiku"}),
        )
        with self.assertRaises(SkillValidationError):
            validate_skill_schema(bad_neg_skill)
        with self.assertRaises(SkillValidationError):
            validate_skill_composition(
                [bad_neg_skill], immutable_policy_text="policy", model_scope="haiku", token_budget=5000
            )

        # 2) Skill evaluated for an unsupported model_scope fails composition and quarantines that scope!
        haiku_only = DeclarativeSkill(
            skill_id="haiku-only",
            version="1.0",
            source_version="rev-1",
            domain="py",
            trigger_pattern=r"sqlite\s+lock",
            negative_examples=("postgres error",),
            body_text="use WAL mode",
            supported_models=frozenset({"haiku"}),
        )
        comp_bad_model = validate_skill_composition(
            [haiku_only], immutable_policy_text="policy", model_scope="sonnet-unsupported", token_budget=5000
        )
        self.assertFalse(comp_bad_model.valid)
        self.assertEqual(comp_bad_model.quarantined_scopes, ("sonnet-unsupported",))
        self.assertTrue(any("unsupported_model_scope" in c for c in comp_bad_model.conflicts))

        # 3) Structured trace export enforces positive schema, controlled provenance, and blocks hidden-label leakage!
        traces = [
            TraceRecord(
                "tr-good",
                "src-1",
                "py",
                frozenset({"vA"}),
                "ORACLE_LABEL_42",
                "structured ok",
                structured_events=(
                    {"kind": "action", "summary": "run pytest", "outcome": "failed"},
                    {"kind": "observation", "summary": "sqlite busy timeout"},
                ),
                provenance_view_id="approved-view-1",
            ),
            TraceRecord(
                "tr-raw-blob",
                "src-1",
                "py",
                frozenset({"vA"}),
                None,
                "unstructured free text blob",
            ),
            TraceRecord(
                "tr-bad-field",
                "src-1",
                "py",
                frozenset({"vA"}),
                None,
                "ok",
                structured_events=({"kind": "action", "summary": "x", "raw_env": "leaked"},),
            ),
            TraceRecord(
                "tr-label-leak",
                "src-1",
                "py",
                frozenset({"vA"}),
                "ORACLE_LABEL_42",
                "contains ORACLE_LABEL_42 inside text",
                structured_events=({"kind": "observation", "summary": "clean"},),
            ),
        ]
        exported, excluded = export_allowlisted_traces(
            traces,
            allowed_views=frozenset({"vA"}),
            revoked_sources=frozenset(),
            require_structured_schema=True,
        )
        self.assertEqual([e.trace_id for e in exported], ["tr-good"])
        self.assertEqual(exported[0].provenance["provenance_view_id"], "approved-view-1")
        self.assertEqual(len(exported[0].export_digest), 64)
        self.assertEqual(
            dict(excluded),
            {
                "tr-raw-blob": "unstructured_blob_rejected",
                "tr-bad-field": "disallowed_trajectory_field",
                "tr-label-leak": "hidden_label_leakage",
            },
        )

        # 4) CustodySplitManifest enforces disjointness across dev vs restricted_promotion AND restricted_promotion vs sealed_final!
        # Family overlap between dev and restricted_promotion:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fam-shared", "fp1", None, 100, "dev"),
                BenchmarkCase("r1", "fam-shared", "fp2", None, 150, "restricted_promotion"),
                BenchmarkCase("s1", "fam-s", "fp3", None, 200, "sealed_final"),
            ])
        # Duplicate content fingerprint between dev and restricted_promotion:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fam-d", "fp-same", None, 100, "dev"),
                BenchmarkCase("r1", "fam-r", "fp-same", None, 150, "restricted_promotion"),
            ])
        # Derivation between dev and restricted_promotion:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fam-d", "fp1", None, 100, "dev"),
                BenchmarkCase("r1", "fam-r", "fp2", "d1", 150, "restricted_promotion"),
            ])
        # Chronology violation between dev and restricted_promotion:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fam-d", "fp1", None, 180, "dev"),
                BenchmarkCase("r1", "fam-r", "fp2", None, 150, "restricted_promotion"),
            ])
        # Chronology violation between restricted_promotion and sealed_final:
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("d1", "fam-d", "fp1", None, 100, "dev"),
                BenchmarkCase("r1", "fam-r", "fp2", None, 250, "restricted_promotion"),
                BenchmarkCase("s1", "fam-s", "fp3", None, 200, "sealed_final"),
            ])
        # Clean strictly ordered disjoint 3-split manifest succeeds:
        ok_manifest = CustodySplitManifest([
            BenchmarkCase("d1", "fam-d", "fp1", None, 100, "dev"),
            BenchmarkCase("r1", "fam-r", "fp2", None, 150, "restricted_promotion"),
            BenchmarkCase("s1", "fam-s", "fp3", None, 200, "sealed_final"),
        ])
        self.assertEqual([c.case_id for c in ok_manifest.optimizer_visible_cases()], ["d1"])


if __name__ == "__main__":
    unittest.main()
