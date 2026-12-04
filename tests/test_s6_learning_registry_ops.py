"""Acceptance and regression tests for T085–T097 (Lab export/skills, custody, registry, paired eval, GC, capacity, drills, packaging)."""
from __future__ import annotations

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection, RevokedAuthorityError
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.delivery.recipients import RecipientTracker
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
    QueryBudgetExhaustedError,
)
from forgeproof.lab.export import IsolatedSkillLibrary, TraceRecord, export_allowlisted_traces
from forgeproof.lab.proposer import simulate_harness2_schedule
from forgeproof.lab.skills import (
    ALWAYS_ON_CHAR_CAP,
    DeclarativeSkill,
    SkillValidationError,
    skill_activates,
    validate_skill_composition,
)
from forgeproof.ops.capacity import CapacityController
from forgeproof.ops.drills import run_operational_drills
from forgeproof.ops.packaging import PackageManifest, verify_os_package_lifecycle
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry, ReleaseRegistryError
from forgeproof.registry.revocation import ScopedRevocationCoordinator
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import ErasedDataError, PinAndErasureManager


class S6LearningRegistryOpsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.now = 1000.0
        self.clock = SuspendAwareClock(lambda: self.now, lambda: self.now, lambda: self.now, clock_uncertainty_s=0.0)
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log",
            self.root / "w" / "hw.json",
            self.blobs,
            domain_id="s6-domain",
            clock=lambda: self.now,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_t085_t086_t087_lab_export_schedule_and_skill_validation(self) -> None:
        # T085: Exclude revoked source, hidden label, ACL mismatch, and dummy credential; isolate duplicate skill names across domains.
        traces = [
            TraceRecord("tr-ok", "src-1", "python", frozenset({"vA"}), "SECRET_ORACLE_LABEL", "clean failure log"),
            TraceRecord("tr-rev", "src-rev", "python", frozenset({"vA"}), None, "from revoked source"),
            TraceRecord("tr-acl", "src-2", "python", frozenset({"vB"}), None, "wrong ACL"),
            TraceRecord("tr-cred", "src-3", "python", frozenset({"vA"}), None, "leaked DUMMY_SECRET_TOKEN_99"),
        ]
        exported, excluded = export_allowlisted_traces(
            traces, allowed_views=frozenset({"vA"}), revoked_sources=frozenset({"src-rev"})
        )
        self.assertEqual([e.trace_id for e in exported], ["tr-ok"])
        self.assertNotIn("SECRET_ORACLE_LABEL", str(exported[0]))
        self.assertEqual(dict(excluded), {"tr-rev": "revoked_source", "tr-acl": "acl_mismatch", "tr-cred": "credential_material_excluded"})

        lib = IsolatedSkillLibrary()
        lib.put(run_id="r1", domain="domA", skill_name="retry_helper", payload={"body": "A"})
        lib.put(run_id="r1", domain="domB", skill_name="retry_helper", payload={"body": "B"})
        self.assertEqual(lib.get(run_id="r1", domain="domA", skill_name="retry_helper")["body"], "A")
        self.assertEqual(lib.get(run_id="r1", domain="domB", skill_name="retry_helper")["body"], "B")

        # T086 (AT-H1): 4k/3k single mode & 7k/6k shared-base dual mode across k=1,2,5,10,20!
        for k in (1, 2, 5, 10, 20):
            s1 = simulate_harness2_schedule(run_id=f"s-{k}", mode="single_mode", k_tasks=k, retry_calls=1, selection_calls=2, reflection_calls=1)
            self.assertEqual(s1.planned_solver_executions, 4 * k)
            self.assertEqual(s1.planned_improvement_stages, 3 * k)
            self.assertEqual(s1.total_editor_calls, 3 * k + 4)

            s2 = simulate_harness2_schedule(run_id=f"d-{k}", mode="shared_base_dual", k_tasks=k)
            self.assertEqual(s2.planned_solver_executions, 7 * k)
            self.assertEqual(s2.planned_improvement_stages, 6 * k)

        # T087 (AT-H2, AT-R08): Triggers, scoped conflict on model B only, exact 23,999/24,000/24,001 char cap!
        sk1 = DeclarativeSkill("sk1", "1.0", "rev1", "py", r"sqlite\s+lock", ("postgres error",), "use WAL mode", supported_models=frozenset({"haiku", "model-A", "model-B"}))
        sk2 = DeclarativeSkill("sk2", "1.0", "rev1", "py", r"timeout", (), "retry with backoff", supported_models=frozenset({"haiku", "model-A", "model-B"}))
        self.assertTrue(skill_activates(sk1, "hit sqlite lock error"))
        self.assertFalse(skill_activates(sk1, "postgres error"))

        with self.assertRaises(SkillValidationError):
            validate_skill_composition([DeclarativeSkill("bad", "1", "r", "d", "x", (), "code", executable=True)], immutable_policy_text="pol", model_scope="haiku", token_budget=5000)

        # Joint conflict on model-B only -> model-A valid, model-B quarantined!
        joint_fn = lambda _sks, scope: ["conflict_on_model_B"] if scope == "model-B" else []
        res_a = validate_skill_composition([sk1, sk2], immutable_policy_text="policy", model_scope="model-A", token_budget=5000, joint_fixture_check_fn=joint_fn)
        res_b = validate_skill_composition([sk1, sk2], immutable_policy_text="policy", model_scope="model-B", token_budget=5000, joint_fixture_check_fn=joint_fn)
        self.assertTrue(res_a.valid)
        self.assertFalse(res_b.valid)
        self.assertEqual(res_b.quarantined_scopes, ("model-B",))

        # Exact 24,000-character always-on boundary with non-ASCII and separator.
        sep = "\n---\n"  # 5 chars; 4 skills => 3 separators = 15 chars.
        # 24000 - 15 = 23985 chars across 4 skills: 3*6000 + 5985 = 23985.
        for delta, expected_valid in ((-1, True), (0, True), (1, False)):
            four = [
                DeclarativeSkill("a", "1", "r", "d", "x", (), "é" * 6000),
                DeclarativeSkill("b", "1", "r", "d", "x", (), "x" * 6000),
                DeclarativeSkill("c", "1", "r", "d", "x", (), "y" * 6000),
                DeclarativeSkill("d", "1", "r", "d", "x", (), "z" * (5985 + delta)),
            ]
            r = validate_skill_composition(four, immutable_policy_text="policy", model_scope="haiku", token_budget=50000, separator=sep)
            self.assertEqual(r.total_chars, ALWAYS_ON_CHAR_CAP + delta)
            self.assertEqual(r.valid, expected_valid)
            self.assertTrue(r.immutable_policy_preserved)

    def test_t088_t089_t090_evaluation_custody_queries_and_promotion_protocol(self) -> None:
        # T088: Split manifest rejects family overlap, duplicate fingerprint, derivation, and chronology violation.
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("c1", "fam-1", "fp1", None, 100, "dev"),
                BenchmarkCase("c2", "fam-1", "fp2", None, 200, "sealed_final"),
            ])
        manifest = CustodySplitManifest([
            BenchmarkCase("c1", "fam-dev", "fp1", None, 100, "dev"),
            BenchmarkCase("c2", "fam-sealed", "fp2", None, 200, "sealed_final"),
        ])
        self.assertEqual([c.case_id for c in manifest.optimizer_visible_cases()], ["c1"])
        with self.assertRaises(SplitLeakageError):
            manifest.sealed_cases(custodian_authorized=False)

        # T089 (AT-R09): Racing duplicate/renamed variants for the final holdout slot; spend survives restart; unauthenticated output denied!
        cust = EvaluationQueryCustodian(
            self.journal, holdout_limits={"sealed-v1": 1}, authorized_custodians=frozenset({"custodian-1"})
        )
        barrier = threading.Barrier(2)
        results: list[str] = []
        lock = threading.Lock()
        admitted_ids: list[str] = []

        def racer(name: str) -> None:
            barrier.wait()
            try:
                q = cust.admit_query(
                    holdout_id="sealed-v1", campaign_id="camp-1", variant_label=name,
                    contender_spec={"skill": "v1"}, operation_key=f"q-{name}", evaluate_fn=lambda _: {"score": 0.9},
                )
                with lock:
                    results.append("ADMITTED")
                    admitted_ids.append(q.query_id)
            except QueryBudgetExhaustedError:
                with lock:
                    results.append("DENIED")

        t1 = threading.Thread(target=racer, args=("variant-A",))
        t2 = threading.Thread(target=racer, args=("variant-B-renamed",))
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(sorted(results), ["ADMITTED", "DENIED"])

        with self.assertRaises(CustodyOutputDeniedError):
            cust.read_output(admitted_ids[0], caller="optimizer-agent")
        self.assertEqual(cust.read_output(admitted_ids[0], caller="custodian-1")["score"], 0.9)

        # Restarted custodian still sees slot spent!
        cust_restarted = EvaluationQueryCustodian(
            self.journal, holdout_limits={"sealed-v1": 1}, authorized_custodians=frozenset({"custodian-1"})
        )
        self.assertEqual(cust_restarted.queries_used("sealed-v1"), 1)

        # T090: Failed final that informs redesign retires confirmation set; small-sample gain cannot make global claim.
        pm = PromotionProtocolManager()
        p_fail = FrozenPromotionProtocol("p1", "set-A", "cand-1", min_families_for_global_claim=20, min_useful_improvement=0.05)
        out_fail = pm.evaluate_final(p_fail, observed_family_count=25, observed_improvement=0.01, ci95_lower=-0.02, informs_redesign_on_failure=True)
        self.assertEqual(out_fail.status, "FAILED_FINAL_RETIRED")
        self.assertTrue(pm.is_retired("set-A"))
        with self.assertRaises(ProtocolViolationError):
            pm.evaluate_final(p_fail, observed_family_count=25, observed_improvement=0.10, ci95_lower=0.04)

        p_small = FrozenPromotionProtocol("p2", "set-B", "cand-2", min_families_for_global_claim=20, min_useful_improvement=0.05)
        out_small = pm.evaluate_final(p_small, observed_family_count=4, observed_improvement=0.25, ci95_lower=0.10)
        self.assertEqual(out_small.status, "PROVISIONAL_SCOPED_ONLY")
        self.assertFalse(out_small.global_claim_allowed)

    def test_t091_t092_t093_registry_revocation_and_paired_evaluation(self) -> None:
        # T091: Active tasks stay pinned to R while next task sees R+1; executable & self-approval rejected; canary rollback works.
        reg = ReleaseRegistry(self.journal)
        r1 = DeclarativeRelease("rel-1", 1, "repo/demo", "lab-1", "rev-1", "dig1", "prof1")
        r2 = DeclarativeRelease("rel-2", 2, "repo/demo", "lab-1", "rev-1", "dig2", "prof1", canary_percentage=100)  # T091: 100% canary => next task is eligible (<100 routes by task-id hash)
        v1 = reg.install_release(r1, expected_pointer_version=0, operation_key="inst-1")
        self.assertEqual(v1, 1)
        reg.pin_task("active-task", "repo/demo")

        # Reject self-approval, executable change, and stale CAS.
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(DeclarativeRelease("bad-self", 2, "repo/demo", "lab-1", "lab-1", "d", "p"), expected_pointer_version=1, operation_key="bad1")
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(DeclarativeRelease("bad-exec", 2, "repo/demo", "lab-1", "rev-1", "d", "p", contains_executable=True), expected_pointer_version=1, operation_key="bad2")
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(r2, expected_pointer_version=0, operation_key="stale-cas")

        reg.install_release(r2, expected_pointer_version=1, operation_key="inst-2")
        reg.pin_task("next-task", "repo/demo")
        self.assertEqual(reg.task_release("active-task"), "rel-1")
        self.assertEqual(reg.task_release("next-task"), "rel-2")
        self.assertEqual(reg.rollback_canary("repo/demo", operation_key="rb-1"), "rel-1")

        # T092: Scoped revocation with 1 active, 1 queued, 1 issued packet fences affected & spares unaffected route!
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED", "t-affected", "admit:t-aff",
            {"repository": "r", "principal": "alice", "release": "rel-bad", "epoch_id": "ep-bad", "deadline": 5000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.journal.append(
            "CONTRACT_ADMITTED", "t-safe", "admit:t-safe",
            {"repository": "r", "principal": "bob", "release": "rel-good", "epoch_id": "ep-good", "deadline": 5000, "scope": ["b.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.proj.replay()
        lm = LeaseManager(self.journal, self.proj, self.clock)
        lm.issue_lease(lease_id="l-bad", task="t-affected", epoch_id="ep-bad", workload="w", incarnation=1, generation=1, request_deadline_s=4000, lease_deadline_s=4000, operation_key="lb")
        ev = EvidenceLedger(self.journal, self.proj)
        mb = JournaledMailbox(self.journal, self.proj, lm, ev)
        m_blob = self.blobs.seal(self.blobs.stage(b'{"pkt":"p92"}'))
        publish_covered(mb,
            task="t-affected", packet_id="pkt-92", recipient="alice", manifest_blob=m_blob, subject="s1",
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1, expected_plan_version=1,
            expected_evidence_revision=0, epoch_id="ep-bad", incarnation=1, lease_id="l-bad",
            target_status="MATCHED_AT_OBSERVATION", access_until_s=5000, operation_key="pub-92",
        )
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.now, acl_check=lambda r, t: True)
        reader.read_packet(task="t-affected", recipient="alice")  # prior read recorded
        tracker = RecipientTracker(self.journal, self.proj, mb)
        coord = ScopedRevocationCoordinator(self.journal, self.proj, mb, tracker)
        rep = coord.revoke_release_scope(
            release_id="rel-bad", reason="composition conflict",
            active_tasks_by_release={"rel-bad": ["t-affected"], "rel-good": ["t-safe"]},
            queued_tasks_by_release={"rel-bad": ["t-queued"]},
            issued_packets_by_release={"rel-bad": [("t-affected", "pkt-92")]},
            operation_key="rev92",
        )
        self.assertEqual(rep.fenced_active_tasks, ("t-affected",))
        self.assertEqual(rep.blocked_queued_tasks, ("t-queued",))
        self.assertEqual(rep.withdrawn_packets, ("pkt-92",))
        self.assertEqual(rep.notices_recorded, 1)
        with self.assertRaises(RevokedAuthorityError):
            self.proj.validate_fence(incarnation=1, release="rel-bad")
        with self.assertRaises(PacketReadDeniedError):
            reader.read_packet(task="t-affected", recipient="alice")
        # Unaffected release continues cleanly!
        self.proj.validate_fence(incarnation=1, epoch_id="ep-good", release="rel-good", task="t-safe")

        # T093: Paired evaluation across incumbent, refined, and library_off with censored outcomes & OOD safe default!
        paired_obs = [
            PairedArmObservation("t1", "f1", "s1", True, "incumbent", True, "ACCEPTED", False, False, 1.0),
            PairedArmObservation("t1", "f1", "s1", True, "refined", True, "ACCEPTED", True, False, 1.1),
            PairedArmObservation("t1", "f1", "s1", True, "library_off", True, "CENSORED_UNOBSERVED", False, False, 1.1),
            PairedArmObservation("t2", "f2", "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t2", "f2", "s1", True, "refined", True, "ACCEPTED", True, False, 1.1),
            PairedArmObservation("t2", "f2", "s1", True, "library_off", False, "REJECTED", False, False, 1.1),
            # Two more families with a clear gain: with only t1/t2 the family-bootstrap lower bound is exactly 0.0,
            # which still includes "no improvement" and must not promote (T093).
            PairedArmObservation("t3", "f4", "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t3", "f4", "s1", True, "refined", True, "ACCEPTED", True, False, 1.1),
            PairedArmObservation("t3", "f4", "s1", True, "library_off", False, "REJECTED", False, False, 1.1),
            PairedArmObservation("t4", "f5", "s1", True, "incumbent", False, "REJECTED", False, False, 1.0),
            PairedArmObservation("t4", "f5", "s1", True, "refined", True, "ACCEPTED", True, False, 1.1),
            PairedArmObservation("t4", "f5", "s1", True, "library_off", False, "REJECTED", False, False, 1.1),
            PairedArmObservation("t-ood", "f3", "ood", False, "incumbent", True, "CENSORED_UNOBSERVED", False, False, 1.0),
        ]
        assess = evaluate_paired_arms(paired_obs, tested_scope=("python-std",))
        self.assertTrue(assess.promote_within_tested_scope)
        self.assertEqual(assess.censored_review_count, 2)
        self.assertEqual(assess.ood_policy_used, "safe_incumbent_default")
        self.assertGreater(assess.experience_gain_over_library_off, 0.0)

    def test_t094_t095_t096_t097_gc_erasure_capacity_drills_and_packaging(self) -> None:
        # T094: Pin/delete arbitration + erasure tombstone replay blocks restored erased trace and holds dependent claim!
        gc = PinAndErasureManager(self.journal, self.blobs)
        b_keep = self.blobs.seal(self.blobs.stage(b"pinned-bytes"))
        b_drop = self.blobs.seal(self.blobs.stage(b"orphan-bytes"))
        b_erase = self.blobs.seal(self.blobs.stage(b"sensitive-trace"))
        gc.pin(b_keep, "pin-1")
        gc.link_derived(b_erase, "claim-dependent-1")

        sweep = gc.sweep_unpinned([b_keep, b_drop])
        self.assertEqual(sweep.preserved_pinned_digests, (b_keep,))
        self.assertEqual(sweep.deleted_digests, (b_drop,))

        gc.erase(b_erase, reason="gdpr-delete", operation_key="erase-1")
        # Simulate restoring old backup bytes for b_erase -> tombstone replay purges it again!
        (self.blobs.blobs / b_erase).write_bytes(b"sensitive-trace")
        purged = gc.replay_erasure_tombstones()
        self.assertEqual(purged, (b_erase,))
        with self.assertRaises(ErasedDataError):
            gc.read_with_erasure_check(b_erase)
        self.assertTrue(gc.is_claim_held_by_erasure("claim-dependent-1"))

        # T095: Separate capacity pools, verifier reserve protection, queueing, and p95.
        cap = CapacityController(caps={"host": 2, "build": 1, "verifier": 1, "gateway": 2}, verifier_reserve=1)
        self.assertEqual(cap.acquire("host", "w-build-1", is_verifier_critical=False), "ADMITTED")
        # 2nd non-verifier work queues to preserve verifier reserve on host!
        self.assertEqual(cap.acquire("host", "w-build-2", is_verifier_critical=False), "QUEUED")
        # Verifier-critical work gets the reserved slot immediately!
        self.assertEqual(cap.acquire("host", "w-ver-1", is_verifier_critical=True), "ADMITTED")
        # Releasing verifier work MUST NOT allow queued non-verifier work to steal the reserved verifier slot!
        self.assertIsNone(cap.release("host", "w-ver-1", latency_ms=42.5))
        # Releasing non-verifier work promotes the queued non-verifier work into the non-verifier slot.
        promoted = cap.release("host", "w-build-1", latency_ms=20.0)
        self.assertEqual(promoted, "w-build-2")
        self.assertEqual(cap.snapshot("host").p95_latency_ms, 42.5)

        # T096: Operational chaos drills.
        drill = run_operational_drills(self.root / "ops_drill")
        self.assertTrue(drill.journal_blob_continuity_ok)
        self.assertTrue(drill.old_controller_fenced)
        self.assertTrue(drill.pre_compromise_witnessed_valid)
        self.assertTrue(drill.compromised_unwitnessed_blocked)
        self.assertTrue(drill.alias_drift_blocked)

        # T097: Ubuntu 24.04 & macOS packaging install/upgrade/conflict/rollback verification.
        v1_bin, v2_bin = b"opencode-1.19.6", b"opencode-1.19.7"
        for target in ("ubuntu-24.04-amd64", "macos-arm64"):
            m1 = PackageManifest(target, "1.19.6", hashlib.sha256(v1_bin).hexdigest(), "forgeproof/tui-v1", ".config/opencode.json", ".local/sock")
            m2 = PackageManifest(target, "1.19.7", hashlib.sha256(v2_bin).hexdigest(), "forgeproof/tui-v2", ".config/opencode.json", ".local/sock")
            out = verify_os_package_lifecycle(
                sandbox_home=self.root / f"pkg-{target}",
                v1_manifest=m1, v2_manifest=m2,
                v1_binary_bytes=v1_bin, v2_binary_bytes=v2_bin,
                preexisting_user_settings={"font": "JetBrains Mono", "plugins": ["my-theme"]},
            )
            self.assertTrue(out.settings_preserved)
            self.assertTrue(out.conflicted_plugins_detected)
            self.assertTrue(out.rollback_verified)


if __name__ == "__main__":
    unittest.main()
