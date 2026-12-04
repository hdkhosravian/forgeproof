"""Focused regression tests for Section 6 audit findings (6.1–6.5: T098–T107)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign, ed25519_verify
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.signoffs import compute_t106_matrix_digest
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.build.dependencies import DependencyManifest, DependencySpec, OfflineDependencyResolver
from forgeproof.build.metadata_hooks import MetadataHookError, MetadataHookStep, run_dynamic_metadata_hook
from forgeproof.build.subjects import (
    SubjectEvidenceBinding,
    SubjectEvidenceRegistry,
    SubjectIdentityError,
    build_interpreted_bundle_subject,
    build_oci_platform_image_subject,
)
from forgeproof.context.index import ImmutableScopedSourceIndex, IndexedSymbol
from forgeproof.core.canonical import canonical_json
from forgeproof.core.data_scope import DataScopeViolationError
from forgeproof.delivery.conditional_merge import (
    HOSTED_CONDITIONAL_MERGE_QUALIFICATION,
    DestinationAuthorityGrant,
    LocalBareGitConditionalMergeDestination,
    VerifiedMergeCandidate,
)
from forgeproof.delivery.mailbox_reads import FencedMailboxReader
from forgeproof.delivery.recipients import RecipientTracker
from forgeproof.ops.release_matrix import (
    OperationalAlarm,
    ReleaseCompatibilityMatrix,
    SupportedCombination,
    combination_at_key,
)
from forgeproof.ops.retention import RetentionPolicyController
from prereq_evidence import prereqs
from forgeproof.registry.rules import MandatoryRule, RuleObligationError, RuleObligationRegistry
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import PinAndErasureManager
from forgeproof.verify.assurance import A3GateDecision, FormalEvidenceArtifact, evaluate_a4_gate


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _sign_receipt(rid: str, key_id: str, priv: bytes, body: dict, seq: int | None = 1) -> WitnessedReceipt:
    msg = b"forgeproof.receipt.v1\x00" + canonical_json(body)
    return WitnessedReceipt(rid, key_id, body, ed25519_sign(priv, msg), witnessed_seq=seq)


class AuditSection6ExtensionsAndReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="s6-audit",
            clock=lambda: 1000.0,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite3", self.journal)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_6_1_release_matrix_rejects_empty_and_binds_per_combination_ats(self) -> None:
        # 1) Empty matrix NEVER returns READY and NEVER claims excluded_denials_verified=True!
        empty = ReleaseCompatibilityMatrix(release_id="rel-empty", combinations=(), alarms=())
        rep_empty = empty.evaluate_readiness(observed_at_results={}, observed_metrics={})
        self.assertEqual(rep_empty.status, "HOLD")
        self.assertEqual(rep_empty.verified_combinations, 0)
        self.assertFalse(rep_empty.excluded_denials_verified)
        self.assertTrue(any("empty_compatibility_matrix" in m for m in rep_empty.missing_evidence))
        self.assertTrue(len(rep_empty.unevaluated_exclusions) > 0)

        # 2) Two combinations sharing AT-R01: passing on combo 1 and failing on combo 2 MUST HOLD!
        c_linux = SupportedCombination(
            role="solver",
            profile="haiku-4.5",
            host="ubuntu-24.04",
            target="mailbox",
            enabled_modes=frozenset({"standard"}),
            required_at_ids=("AT-R01", "AT-F10"),
            rollback_ref="rel-prev",
            rollback_tested=True,
            owner_approved=True,
        )
        c_macos = SupportedCombination(
            role="solver",
            profile="haiku-4.5",
            host="macos-arm64",
            target="mailbox",
            enabled_modes=frozenset({"standard"}),
            required_at_ids=("AT-R01", "AT-F10"),
            rollback_ref="rel-prev",
            rollback_tested=True,
            owner_approved=True,
        )
        matrix = ReleaseCompatibilityMatrix(
            release_id="rel-dual-os",
            combinations=(c_linux, c_macos),
            alarms=(OperationalAlarm("stall_p95_ms", 5000.0, "ms", "page"),),
            prerequisite_evidence=prereqs("rel-dual-os"),
        )

        # Flat unscoped AT results are ambiguous across multiple combinations -> HOLD!
        rep_flat = matrix.evaluate_readiness(
            observed_at_results={"AT-R01": "PASS", "AT-F10": "PASS"},
            observed_metrics={"stall_p95_ms": 100.0},
        )
        self.assertEqual(rep_flat.status, "HOLD")
        self.assertTrue(any("UNSCOPED_AMBIGUOUS" in m for m in rep_flat.missing_evidence))

        # Scoped results: linux PASS, macos AT-R01 FAIL -> HOLD with verified_combinations=1!
        scoped_mixed = {
            combination_at_key(c_linux, "AT-R01"): "PASS",
            combination_at_key(c_linux, "AT-F10"): "PASS",
            combination_at_key(c_macos, "AT-R01"): "FAIL",
            combination_at_key(c_macos, "AT-F10"): "PASS",
        }
        rep_mixed = matrix.evaluate_readiness(
            observed_at_results=scoped_mixed,
            observed_metrics={"stall_p95_ms": 100.0},
        )
        self.assertEqual(rep_mixed.status, "HOLD")
        self.assertEqual(rep_mixed.verified_combinations, 1)

        # Scoped results all PASS, but NaN alarm metric -> HOLD!
        scoped_pass = dict(scoped_mixed)
        scoped_pass[combination_at_key(c_macos, "AT-R01")] = "PASS"
        rep_nan = matrix.evaluate_readiness(
            observed_at_results=scoped_pass,
            observed_metrics={"stall_p95_ms": float("nan")},
        )
        self.assertEqual(rep_nan.status, "HOLD")
        self.assertTrue(len(rep_nan.alarm_breaches) == 1)
        with self.assertRaises(ValueError):
            compute_t106_matrix_digest(matrix, scoped_pass, {"stall_p95_ms": float("nan")})

        # Empty probe_excluded_modes -> HOLD with excluded_denials_verified=False!
        rep_no_probe = matrix.evaluate_readiness(
            observed_at_results=scoped_pass,
            observed_metrics={"stall_p95_ms": 100.0},
            probe_excluded_modes=(),
        )
        self.assertEqual(rep_no_probe.status, "HOLD")
        self.assertFalse(rep_no_probe.excluded_denials_verified)

        # All scoped ATs PASS + finite alarms + probed exclusions -> READY!
        rep_ready = matrix.evaluate_readiness(
            observed_at_results=scoped_pass,
            observed_metrics={"stall_p95_ms": 100.0},
            probe_excluded_modes=("lab", "search", "conditional_merge"),
        )
        self.assertEqual(rep_ready.status, "READY")
        self.assertEqual(rep_ready.verified_combinations, 2)
        self.assertTrue(rep_ready.excluded_denials_verified)
        self.assertEqual(rep_ready.unevaluated_exclusions, ())
        self.assertEqual(len(compute_t106_matrix_digest(matrix, scoped_pass, {"stall_p95_ms": 100.0})), 64)

    def test_6_2_a4_formal_proof_blob_checker_receipt_subject_binding_and_hook_timeout(self) -> None:
        trust = TrustCustodian(self.journal, self.proj, verify_fn=ed25519_verify, require_authenticated_custodian=False)
        v_priv, v_pub = ed25519_generate_keypair()
        o_priv, o_pub = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="cust-1", key_id="inc-v1", role="verifier", public_key=v_pub, operation_key="en-v")
        trust.enroll_key(custodian_id="cust-1", key_id="owner-1", role="owner", public_key=o_pub, operation_key="en-o")

        subj_digest = _sha("subject-exact")
        sibling_digest = _sha("subject-sibling")
        tool_digest = _sha("tlc-checker-v2")
        a3_ok = A3GateDecision("PASSED", "payments", subj_digest, "durable", False, ())

        inc_v = _sign_receipt("vr-1", "inc-v1", v_priv, {"subject_digest": subj_digest, "outcome": "PASS"})
        expert = _sign_receipt("er-1", "owner-1", o_priv, {"subject_digest": subj_digest, "decision": "APPROVED"})

        # 1) Missing proof blob -> HOLD!
        missing_proof = FormalEvidenceArtifact("pf-miss", "model_check", subj_digest, _sha("not-in-blobs"), tool_digest, "PASS")
        dec_miss = evaluate_a4_gate(
            trust_custodian=trust,
            task_class="payments",
            subject_digest=subj_digest,
            challenger_id="challenger-1",
            a3_decision=a3_ok,
            required_formal_kinds=frozenset({"model_check"}),
            formal_artifacts=(missing_proof,),
            incumbent_verifier_receipt=inc_v,
            expert_approval_receipt=expert,
            incumbent_verifier_key_ids=frozenset({"inc-v1"}),
            blob_store=self.blobs,
            require_verified_formal_artifacts=True,
        )
        self.assertEqual(dec_miss.status, "HOLD")
        self.assertTrue(any("blob missing or corrupt" in r for r in dec_miss.reasons))

        # 2) Real proof blob sealed, but checker receipt bound to SIBLING subject -> HOLD!
        proof_digest = self.blobs.seal(self.blobs.stage(b"TLA+ proof transcript verified"))
        real_proof = FormalEvidenceArtifact("pf-1", "model_check", subj_digest, proof_digest, tool_digest, "PASS")
        sibling_checker_rcpt = _sign_receipt(
            "chk-sib",
            "inc-v1",
            v_priv,
            {
                "subject_digest": sibling_digest,
                "artifact_digest": proof_digest,
                "verifier_tool_digest": tool_digest,
                "kind": "model_check",
                "outcome": "PASS",
            },
        )
        dec_sib = evaluate_a4_gate(
            trust_custodian=trust,
            task_class="payments",
            subject_digest=subj_digest,
            challenger_id="challenger-1",
            a3_decision=a3_ok,
            required_formal_kinds=frozenset({"model_check"}),
            formal_artifacts=(real_proof,),
            incumbent_verifier_receipt=inc_v,
            expert_approval_receipt=expert,
            incumbent_verifier_key_ids=frozenset({"inc-v1"}),
            blob_store=self.blobs,
            formal_checker_receipts=(sibling_checker_rcpt,),
            require_verified_formal_artifacts=True,
        )
        self.assertEqual(dec_sib.status, "HOLD")

        # 3) Exact proof blob + signed incumbent checker receipt -> APPROVED!
        good_checker_rcpt = _sign_receipt(
            "chk-ok",
            "inc-v1",
            v_priv,
            {
                "subject_digest": subj_digest,
                "artifact_digest": proof_digest,
                "verifier_tool_digest": tool_digest,
                "kind": "model_check",
                "outcome": "PASS",
            },
        )
        dec_ok = evaluate_a4_gate(
            trust_custodian=trust,
            task_class="payments",
            subject_digest=subj_digest,
            challenger_id="challenger-1",
            a3_decision=a3_ok,
            required_formal_kinds=frozenset({"model_check"}),
            formal_artifacts=(real_proof,),
            incumbent_verifier_receipt=inc_v,
            expert_approval_receipt=expert,
            incumbent_verifier_key_ids=frozenset({"inc-v1"}),
            blob_store=self.blobs,
            formal_checker_receipts=(good_checker_rcpt,),
            require_verified_formal_artifacts=True,
        )
        self.assertEqual(dec_ok.status, "APPROVED")

        # 4) SubjectEvidenceRegistry with TrustCustodian rejects unsigned/forged bindings and invalidates on OCI/interpreter change!
        strict_reg = SubjectEvidenceRegistry(trust_custodian=trust)
        py_v1 = build_interpreted_bundle_subject(
            name="app", platform="linux", source_tree_digest=_sha("s"), interpreter_digest=_sha("py1"), dependency_graph_digest=_sha("d")
        )
        py_v2 = build_interpreted_bundle_subject(
            name="app", platform="linux", source_tree_digest=_sha("s"), interpreter_digest=_sha("py2"), dependency_graph_digest=_sha("d")
        )
        with self.assertRaises(SubjectIdentityError):
            strict_reg.record(SubjectEvidenceBinding("r-unsigned", py_v1.identity_digest, "c1", "PASS"))
        signed_sub_rcpt = _sign_receipt(
            "r-signed", "inc-v1", v_priv, {"subject_digest": py_v1.identity_digest, "criterion": "c1", "outcome": "PASS"}
        )
        strict_reg.record(
            SubjectEvidenceBinding("r-signed", py_v1.identity_digest, "c1", "PASS", signer_key_id="inc-v1", receipt=signed_sub_rcpt)
        )
        self.assertTrue(strict_reg.has_applicable_pass(py_v1, required_criteria=frozenset({"c1"}))[0])
        self.assertFalse(strict_reg.has_applicable_pass(py_v2, required_criteria=frozenset({"c1"}))[0])

        oci_1 = build_oci_platform_image_subject(
            name="img", platform="linux/amd64", platform_manifest_digest=_sha("m"), layer_digests=(_sha("l1"),), runtime_closure_digest=_sha("r")
        )
        oci_2 = build_oci_platform_image_subject(
            name="img", platform="linux/amd64", platform_manifest_digest=_sha("m"), layer_digests=(_sha("l1-mut"),), runtime_closure_digest=_sha("r")
        )
        self.assertNotEqual(oci_1.identity_digest, oci_2.identity_digest)

        # 5) Hanging metadata hook times out cleanly!
        dep_bytes = b"wheel"
        dep_sha = hashlib.sha256(dep_bytes).hexdigest()
        resolver = OfflineDependencyResolver(self.blobs)
        resolver.stage_verified_archive(dep_bytes, expected_sha256=dep_sha)
        manifest = DependencyManifest(
            "m1", "linux", "owner", frozenset({"pkg"}), (DependencySpec("pkg", "1.0", dep_sha, frozenset({"linux"})),)
        )

        def hanging_hook(_sb, _step):
            time.sleep(5.0)
            return MetadataHookStep(("pkg",), done=True)

        t0 = time.monotonic()
        with self.assertRaises(MetadataHookError):
            run_dynamic_metadata_hook(
                hook_id="hook-hang",
                scratch_root=self.root / "hook_scratch",
                immutable_inputs={"pyproject.toml": b""},
                manifest=manifest,
                resolver=resolver,
                hook_fn=hanging_hook,
                timeout_s=0.15,
            )
        self.assertLess(time.monotonic() - t0, 2.0)

    def test_6_3_source_index_atomic_overlay_edit_and_compartment_scoped_lookup(self) -> None:
        base = ImmutableScopedSourceIndex(
            "rev-1",
            (
                IndexedSymbol("shared_fn", "a/mod.py", "comp-A", "src-A", "def shared_fn(): return 'A'"),
                IndexedSymbol("shared_fn", "b/mod.py", "comp-B", "src-B", "def shared_fn(): return 'B'"),
            ),
        )
        overlay = base.open_attempt_overlay(
            attempt_id="att-1",
            allowed_compartments=frozenset({"comp-A", "comp-B"}),
            live_active_sources=frozenset({"src-A", "src-B"}),
        )

        # 1) Lookup with requested_compartment returns ONLY that compartment (never leaks comp-B into comp-A lookup)!
        res_a = overlay.lookup("shared_fn", requested_compartment="comp-A")
        self.assertEqual(res_a.status, "FOUND")
        self.assertEqual([e.compartment for e in res_a.entries], ["comp-A"])
        self.assertEqual(res_a.entries[0].definition, "def shared_fn(): return 'A'")

        res_b = overlay.lookup("shared_fn", requested_compartment="comp-B")
        self.assertEqual(res_b.status, "FOUND")
        self.assertEqual([e.compartment for e in res_b.entries], ["comp-B"])

        # 2) Rejected mixed valid+invalid batch leaves base and prior overlay entries untouched (transactional)!
        with self.assertRaises(DataScopeViolationError):
            overlay.edit_file(
                file_path="a/mod.py",
                compartment="comp-A",
                source_id="src-A",
                updated_symbols=(
                    IndexedSymbol("shared_fn", "a/mod.py", "comp-A", "src-A", "def shared_fn(): return 'A-mutated'"),
                    IndexedSymbol("evil_sym", "a/mod.py", "comp-FORBIDDEN", "src-A", "bad"),
                ),
            )
        # Base symbol must NOT have been invalidated or replaced!
        after_fail = overlay.lookup("shared_fn", requested_compartment="comp-A")
        self.assertFalse(after_fail.from_overlay)
        self.assertEqual(after_fail.entries[0].definition, "def shared_fn(): return 'A'")

    def test_6_4_typed_rule_observations_and_expiry_specific_retention_check(self) -> None:
        rules = RuleObligationRegistry(self.journal, authorized_observers=frozenset({"verifier-1"}))
        rules.register_rule(
            MandatoryRule("R1", "repo:core", "auth_check", "require", "Verify auth", "sec-owner"),
            operation_key="reg-r1",
        )
        subj = _sha("subject-rule")

        # Reject truthy non-bool satisfied values (1, "yes").
        for non_bool in (1, "yes", ["ok"]):
            with self.assertRaises(ValueError):
                rules.record_compliance_observation(
                    observation_id="o-bad-bool",
                    scope="repo:core",
                    subject_digest=subj,
                    obligation_key="auth_check",
                    observer_id="verifier-1",
                    candidate_id="cand-1",
                    satisfied=non_bool,  # type: ignore[arg-type]
                    operation_key="op-bad-bool",
                )
        # Reject unregistered obligation_key.
        with self.assertRaises(RuleObligationError):
            rules.record_compliance_observation(
                observation_id="o-bad-ob",
                scope="repo:core",
                subject_digest=subj,
                obligation_key="nonexistent_obligation",
                observer_id="verifier-1",
                candidate_id="cand-1",
                satisfied=True,
                operation_key="op-bad-ob",
            )
        # Reject unauthorized observer.
        with self.assertRaises(RuleObligationError):
            rules.record_compliance_observation(
                observation_id="o-unauth",
                scope="repo:core",
                subject_digest=subj,
                obligation_key="auth_check",
                observer_id="random-observer",
                candidate_id="cand-1",
                satisfied=True,
                operation_key="op-unauth",
            )
        # Authorized observer + compiled obligation + explicit bool succeeds.
        obs_ok = rules.record_compliance_observation(
            observation_id="o-ok",
            scope="repo:core",
            subject_digest=subj,
            obligation_key="auth_check",
            observer_id="verifier-1",
            candidate_id="cand-1",
            satisfied=True,
            operation_key="op-ok",
        )
        self.assertTrue(obs_ok.satisfied)

        # T105 retention expiry check: missing packet or wrong recipient does NOT satisfy expired_packet_unreadable!
        now = [100.0]
        clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=0.0)
        leases = LeaseManager(self.journal, self.proj, clock)
        evidence = EvidenceLedger(self.journal, self.proj)
        mailbox = JournaledMailbox(self.journal, self.proj, leases, evidence)
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True)
        recipients = RecipientTracker(self.journal, self.proj, mailbox)
        gc = PinAndErasureManager(self.journal, self.blobs)
        retention = RetentionPolicyController(self.journal, gc, reader, recipients)

        self.journal.mint_incarnation("inc-64", reason="boot")
        inc = self.journal.current_incarnation()
        self.journal.append(
            "CONTRACT_ADMITTED",
            "t-exp-64",
            "admit:t-exp-64",
            {"repository": "r", "principal": "alice", "release": "rel-1", "epoch_id": "ep-64", "deadline": 500, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=inc,
        )
        self.proj.replay()
        leases.issue_lease(
            lease_id="l-64", task="t-exp-64", epoch_id="ep-64", workload="w", incarnation=inc, generation=1,
            request_deadline_s=400, lease_deadline_s=400, operation_key="lease-64",
        )
        pkt_blob = self.blobs.seal(self.blobs.stage(b"pkt-bytes"))
        audit_blob = self.blobs.seal(self.blobs.stage(b"audit-bytes"))
        erased_bytes = b"erased-bytes"
        erased_blob = self.blobs.seal(self.blobs.stage(erased_bytes))
        publish_covered(mailbox, 
            task="t-exp-64", packet_id="pkt-64", recipient="alice", manifest_blob=pkt_blob, subject=_sha("s64"),
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1, expected_plan_version=1,
            expected_evidence_revision=0, epoch_id="ep-64", incarnation=inc, lease_id="l-64",
            target_status="MATCHED_AT_OBSERVATION", access_until_s=150, operation_key="pub-64",
        )
        retention.register_retention(
            object_id="aud-64", retention_class="audit_hold", digest=audit_blob, hold_id="h-64", operation_key="ret-64"
        )

        # Wrong recipient at t=100 (pre-expiry) raises RECIPIENT_MISMATCH, NOT EXPIRED -> expired_packet_unreadable MUST be False!
        rep_wrong_rcpt = retention.validate_deployment_controls(
            expired_packet_task="t-exp-64",
            expired_packet_recipient="bob",
            audit_hold_digest=audit_blob,
            erased_source_digest=erased_blob,
            derived_trace_id="tr-64",
            restored_backup_bytes=erased_bytes,
            revoked_packet_task="t-exp-64",
            revoked_packet_id="pkt-64",
        )
        self.assertFalse(rep_wrong_rcpt.expired_packet_unreadable)

        # Fresh packet for real pre-expiry -> advance clock -> EXPIRED transition proof!
        self.journal.append(
            "CONTRACT_ADMITTED",
            "t-exp-trans",
            "admit:t-exp-trans",
            {"repository": "r", "principal": "alice", "release": "rel-1", "epoch_id": "ep-t", "deadline": 500, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=inc,
        )
        self.proj.replay()
        leases.issue_lease(
            lease_id="l-t", task="t-exp-trans", epoch_id="ep-t", workload="w", incarnation=inc, generation=1,
            request_deadline_s=400, lease_deadline_s=400, operation_key="lease-t",
        )
        publish_covered(mailbox, 
            task="t-exp-trans", packet_id="pkt-t", recipient="alice", manifest_blob=pkt_blob, subject=_sha("st"),
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1, expected_plan_version=1,
            expected_evidence_revision=0, epoch_id="ep-t", incarnation=inc, lease_id="l-t",
            target_status="MATCHED_AT_OBSERVATION", access_until_s=150, operation_key="pub-t",
        )
        readable_before, expired_after, code = retention.verify_expiry_transition(
            task="t-exp-trans",
            recipient="alice",
            advance_clock_fn=lambda: now.__setitem__(0, 200.0),
        )
        self.assertTrue(readable_before)
        self.assertTrue(expired_after)
        self.assertEqual(code, "EXPIRED")

    def test_6_5_local_bare_git_atomic_cas_predecessor_rejection_and_lost_ack_reconciliation(self) -> None:
        self.assertEqual(HOSTED_CONDITIONAL_MERGE_QUALIFICATION, "OPEN_GATED_OFF_BY_DEFAULT")

        # Create a real local bare Git repository + working clone to produce real Git commits and trees.
        bare = self.root / "remote.git"
        work = self.root / "work"
        env = dict(os.environ)
        env.update(
            {
                "GIT_AUTHOR_NAME": "Forgeproof Test",
                "GIT_AUTHOR_EMAIL": "test@forgeproof.local",
                "GIT_COMMITTER_NAME": "Forgeproof Test",
                "GIT_COMMITTER_EMAIL": "test@forgeproof.local",
            }
        )
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True)

        def commit_file(name: str, content: str, msg: str) -> tuple[str, str]:
            (work / name).write_text(content, encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", name], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", msg], check=True, capture_output=True, env=env)
            commit_oid = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()
            tree_oid = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True
            ).stdout.strip()
            return commit_oid, tree_oid

        base_oid, _ = commit_file("app.py", "x = 1\n", "base commit")
        subprocess.run(["git", "-C", str(work), "push", "origin", "HEAD:refs/heads/main"], check=True, capture_output=True)

        # Create candidate commit c1 built on base_oid and push it to a staging ref in bare repo so its objects exist there.
        c1_oid, c1_tree = commit_file("app.py", "x = 2\n", "verified candidate c1")
        subprocess.run(["git", "-C", str(work), "push", "origin", f"{c1_oid}:refs/candidates/c1"], check=True, capture_output=True)

        # Advance refs/heads/main externally to a competing commit on base_oid!
        subprocess.run(["git", "-C", str(work), "checkout", base_oid], check=True, capture_output=True)
        ext_oid, _ = commit_file("other.py", "y = 99\n", "external main advance")
        subprocess.run(["git", "-C", str(work), "push", "origin", f"{ext_oid}:refs/heads/main"], check=True, capture_output=True)

        dest = LocalBareGitConditionalMergeDestination(
            self.journal, bare_repo_path=bare, repo="local/demo", target_ref="refs/heads/main"
        )
        # Disabled by default without explicit grant.
        cand_stale = VerifiedMergeCandidate(
            task_id="t-git-1",
            subject_digest=_sha("sub-c1"),
            verified_tree_digest=c1_tree,
            expected_prior_oid=base_oid,
            candidate_tree_digest=c1_tree,
            receipt_verified=True,
            candidate_commit_oid=c1_oid,
        )
        self.assertEqual(
            dest.conditional_merge(grant_id=None, principal="merge-bot", candidate=cand_stale, operation_key="m-dis").status,
            "REJECTED_DISABLED",
        )

        dest.install_grant(
            DestinationAuthorityGrant(
                grant_id="grant-local-1",
                repo="local/demo",
                target_ref="refs/heads/main",
                authorized_principal="merge-bot",
                enabled=True,
            )
        )

        # Real `git update-ref` rejects stale predecessor base_oid because real refs/heads/main is now ext_oid!
        res_stale = dest.conditional_merge(
            grant_id="grant-local-1", principal="merge-bot", candidate=cand_stale, operation_key="m-stale"
        )
        self.assertEqual(res_stale.status, "REJECTED_PREDECESSOR_ADVANCED")
        self.assertEqual(res_stale.resulting_oid, ext_oid)
        self.assertIsNotNone(res_stale.new_subject_requirement)
        self.assertEqual(res_stale.new_subject_requirement.new_base_oid, ext_oid)

        # Build re-verified commit c2 on top of ext_oid and push object to bare repo.
        c2_oid, c2_tree = commit_file("app.py", "x = 2\n", "reverified candidate c2 on ext_oid")
        subprocess.run(["git", "-C", str(work), "push", "origin", f"{c2_oid}:refs/candidates/c2"], check=True, capture_output=True)

        # Mismatched tree digest against real Git commit tree rejected!
        bad_tree_cand = VerifiedMergeCandidate(
            task_id="t-git-1",
            subject_digest=_sha("sub-c2"),
            verified_tree_digest="f" * 40,
            expected_prior_oid=ext_oid,
            candidate_tree_digest="f" * 40,
            receipt_verified=True,
            candidate_commit_oid=c2_oid,
        )
        self.assertEqual(
            dest.conditional_merge(
                grant_id="grant-local-1", principal="merge-bot", candidate=bad_tree_cand, operation_key="m-bad-tree"
            ).status,
            "REJECTED_TREE_MISMATCH",
        )

        # Valid re-verified candidate merges via real atomic `git update-ref`!
        cand_ok = VerifiedMergeCandidate(
            task_id="t-git-1",
            subject_digest=res_stale.new_subject_requirement.required_subject_id,
            verified_tree_digest=c2_tree,
            expected_prior_oid=ext_oid,
            candidate_tree_digest=c2_tree,
            receipt_verified=True,
            candidate_commit_oid=c2_oid,
        )
        res_ok = dest.conditional_merge(
            grant_id="grant-local-1", principal="merge-bot", candidate=cand_ok, operation_key="m-ok"
        )
        self.assertEqual(res_ok.status, "MERGED")
        self.assertEqual(res_ok.resulting_oid, c2_oid)
        self.assertEqual(dest.current_git_oid(), c2_oid)

        # Lost-ACK replay after restart returns exact MERGED result cleanly!
        dest_restarted = LocalBareGitConditionalMergeDestination(
            self.journal, bare_repo_path=bare, repo="local/demo", target_ref="refs/heads/main"
        )
        dest_restarted.install_grant(
            DestinationAuthorityGrant(
                grant_id="grant-local-1",
                repo="local/demo",
                target_ref="refs/heads/main",
                authorized_principal="merge-bot",
                enabled=True,
            )
        )
        res_replay = dest_restarted.conditional_merge(
            grant_id="grant-local-1", principal="merge-bot", candidate=cand_ok, operation_key="m-ok"
        )
        self.assertEqual(res_replay.status, "MERGED")
        self.assertEqual(res_replay.resulting_oid, c2_oid)


if __name__ == "__main__":
    unittest.main()
