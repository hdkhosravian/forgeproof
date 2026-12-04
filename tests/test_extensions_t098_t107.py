"""Tests for T098-T107 additional slices and operational controls."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.build.dependencies import (
    DependencyDigestMismatchError,
    DependencyManifest,
    DependencySpec,
    MissingPlatformInputError,
    OfflineDependencyResolver,
    UndeclaredDependencyError,
)
from forgeproof.build.metadata_hooks import (
    MetadataHookError,
    MetadataHookStep,
    run_dynamic_metadata_hook,
)
from forgeproof.build.subjects import (
    SubjectEvidenceBinding,
    SubjectEvidenceRegistry,
    SubjectIdentityError,
    build_interpreted_bundle_subject,
    build_oci_platform_image_subject,
    build_service_bundle_subject,
)
from forgeproof.context.index import ImmutableScopedSourceIndex, IndexedSymbol
from forgeproof.core.canonical import canonical_json
from forgeproof.core.data_scope import DataScopeViolationError
from forgeproof.delivery.conditional_merge import (
    ConditionalMergeDestination,
    DestinationAuthorityGrant,
    VerifiedMergeCandidate,
)
from forgeproof.delivery.mailbox_reads import FencedMailboxReader
from forgeproof.delivery.recipients import RecipientTracker
from forgeproof.ops.release_matrix import (
    EntryPointDeniedError,
    OperationalAlarm,
    ReleaseCompatibilityMatrix,
    SupportedCombination,
)
from forgeproof.ops.retention import RetentionPolicyController
from prereq_evidence import prereqs
from forgeproof.registry.rules import (
    MandatoryRule,
    RoutineRefactorGrant,
    RuleObligationError,
    RuleObligationRegistry,
)
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import PinAndErasureManager
from forgeproof.verify.assurance import (
    AdverseConditionScenario,
    FormalEvidenceArtifact,
    evaluate_a3_gate,
    evaluate_a4_gate,
    run_a3_adverse_condition_driver,
)
from forgeproof.verify.isolated import IsolatedVerifier


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _fake_sign(key_bytes: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(key_bytes + msg).digest()


def _fake_verify(pub: bytes, sig: bytes, msg: bytes) -> None:
    if sig != hashlib.sha256(pub + msg).digest():
        raise ValueError("bad signature")


class ExtensionsT098T107Tests(unittest.TestCase):
    def test_t098_t099_offline_dependencies_and_credential_free_metadata_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            resolver = OfflineDependencyResolver(blobs)

            pkg_a_bytes = b"immutable-wheel-bytes-linux-a"
            pkg_a_sha = hashlib.sha256(pkg_a_bytes).hexdigest()
            resolver.stage_verified_archive(pkg_a_bytes, expected_sha256=pkg_a_sha)

            manifest = DependencyManifest(
                manifest_id="dep-m1",
                target_platform="linux-amd64",
                approved_by="repo-owner",
                required_names=frozenset({"pkg-a"}),
                specs=(
                    DependencySpec("pkg-a", "1.0.0", pkg_a_sha, frozenset({"linux-amd64"})),
                ),
            )
            graph = resolver.resolve_offline(manifest)
            self.assertFalse(graph.scripts_executed)
            self.assertEqual(graph.resolved_digests["pkg-a==1.0.0"], pkg_a_sha)

            # Negative 1: missing platform input blocks.
            macos_manifest = DependencyManifest(
                manifest_id="dep-m2",
                target_platform="macos-arm64",
                approved_by="repo-owner",
                required_names=frozenset({"pkg-a"}),
                specs=manifest.specs,
            )
            with self.assertRaises(MissingPlatformInputError):
                resolver.resolve_offline(macos_manifest)

            # Negative 2: wrong digest blocks.
            with self.assertRaises(DependencyDigestMismatchError):
                resolver.stage_verified_archive(b"tampered", expected_sha256=pkg_a_sha)

            # Negative 3: undeclared dependency fetch blocks.
            with self.assertRaises(UndeclaredDependencyError):
                resolver.resolve_offline(manifest, requested_names=frozenset({"pkg-a", "evil-dep"}))

            # T099 positive: benign metadata hook writes guest-local marker only and sees no mirror secret.
            host_marker = root / "host_should_not_exist.txt"

            def benign_hook(sandbox, step_idx):
                _ = sandbox.read_input("pyproject.toml")
                return MetadataHookStep(
                    proposed_dependencies=("pkg-a",),
                    done=True,
                    guest_marker_path="meta.marker",
                    guest_marker_bytes=b"guest-only",
                )

            res = run_dynamic_metadata_hook(
                hook_id="hook-benign",
                scratch_root=root / "guest_scratch",
                immutable_inputs={"pyproject.toml": b"[project]\nname='demo'\n"},
                manifest=manifest,
                resolver=resolver,
                hook_fn=benign_hook,
                max_iterations=3,
            )
            self.assertFalse(res.mirror_credentials_exposed)
            self.assertEqual(res.iterations_used, 1)
            self.assertEqual(len(res.guest_scratch_markers), 1)
            self.assertTrue(res.guest_scratch_markers[0].exists())
            self.assertFalse(host_marker.exists())

            # T099 negative 1: credential read inside metadata hook is denied.
            def secret_seeking_hook(sandbox, _step):
                sandbox.read_credential("MIRROR_TOKEN")
                return MetadataHookStep(("pkg-a",), done=True)

            with self.assertRaises(MetadataHookError):
                run_dynamic_metadata_hook(
                    hook_id="hook-secret",
                    scratch_root=root / "guest_scratch_2",
                    immutable_inputs={"pyproject.toml": b""},
                    manifest=manifest,
                    resolver=resolver,
                    hook_fn=secret_seeking_hook,
                )

            # T099 negative 2: undeclared material cannot enter frozen build.
            def undeclared_hook(_sandbox, _step):
                return MetadataHookStep(("pkg-a", "sneaky-dep"), done=True)

            with self.assertRaises(MetadataHookError):
                run_dynamic_metadata_hook(
                    hook_id="hook-undeclared",
                    scratch_root=root / "guest_scratch_3",
                    immutable_inputs={"pyproject.toml": b""},
                    manifest=manifest,
                    resolver=resolver,
                    hook_fn=undeclared_hook,
                )

            # T099 negative 3: non-terminating hook hits finite iteration limit.
            with self.assertRaises(MetadataHookError):
                run_dynamic_metadata_hook(
                    hook_id="hook-loop",
                    scratch_root=root / "guest_scratch_4",
                    immutable_inputs={"pyproject.toml": b""},
                    manifest=manifest,
                    resolver=resolver,
                    hook_fn=lambda _sb, _i: MetadataHookStep(("pkg-a",), done=False),
                    max_iterations=2,
                )

    def test_t100_multi_subject_types_and_evidence_invalidation(self) -> None:
        # Reject raw unresolved OCI index.
        with self.assertRaises(SubjectIdentityError):
            build_oci_platform_image_subject(
                name="svc",
                platform="multi",
                platform_manifest_digest=_sha("idx"),
                layer_digests=(_sha("l1"),),
                runtime_closure_digest=_sha("rt"),
                is_unresolved_index=True,
            )

        # Two platform variants resolve to distinct identities.
        img_amd64 = build_oci_platform_image_subject(
            name="svc",
            platform="linux/amd64",
            platform_manifest_digest=_sha("m-amd64"),
            layer_digests=(_sha("l1"), _sha("l2")),
            runtime_closure_digest=_sha("rt-amd64"),
        )
        img_arm64 = build_oci_platform_image_subject(
            name="svc",
            platform="linux/arm64",
            platform_manifest_digest=_sha("m-arm64"),
            layer_digests=(_sha("l1"), _sha("l2")),
            runtime_closure_digest=_sha("rt-arm64"),
        )
        img_changed_layer = build_oci_platform_image_subject(
            name="svc",
            platform="linux/amd64",
            platform_manifest_digest=_sha("m-amd64"),
            layer_digests=(_sha("l1"), _sha("l2-mutated")),
            runtime_closure_digest=_sha("rt-amd64"),
        )
        self.assertNotEqual(img_amd64.identity_digest, img_arm64.identity_digest)
        self.assertNotEqual(img_amd64.identity_digest, img_changed_layer.identity_digest)

        # Changing interpreter digest changes interpreted bundle identity.
        py_v1 = build_interpreted_bundle_subject(
            name="worker",
            platform="linux-amd64",
            source_tree_digest=_sha("src"),
            interpreter_digest=_sha("py3.12.1"),
            dependency_graph_digest=_sha("deps"),
        )
        py_v2 = build_interpreted_bundle_subject(
            name="worker",
            platform="linux-amd64",
            source_tree_digest=_sha("src"),
            interpreter_digest=_sha("py3.12.2"),
            dependency_graph_digest=_sha("deps"),
        )
        self.assertNotEqual(py_v1.identity_digest, py_v2.identity_digest)

        # Changing migration order invalidates prior service bundle evidence.
        svc_a = build_service_bundle_subject(
            name="payments",
            platform="linux-amd64",
            service_artifact_digest=_sha("bin"),
            migration_digests=(_sha("001.sql"), _sha("002.sql")),
            config_schema_digest=_sha("cfg"),
        )
        svc_reordered = build_service_bundle_subject(
            name="payments",
            platform="linux-amd64",
            service_artifact_digest=_sha("bin"),
            migration_digests=(_sha("002.sql"), _sha("001.sql")),
            config_schema_digest=_sha("cfg"),
        )
        registry = SubjectEvidenceRegistry()
        registry.record(SubjectEvidenceBinding("r1", svc_a.identity_digest, "e2e", "PASS"))
        ok_a, _ = registry.has_applicable_pass(svc_a, required_criteria=frozenset({"e2e"}))
        ok_reordered, missing = registry.has_applicable_pass(
            svc_reordered, required_criteria=frozenset({"e2e"})
        )
        self.assertTrue(ok_a)
        self.assertFalse(ok_reordered)
        self.assertEqual(missing, ("e2e",))

    def test_t101_t102_a3_adverse_driver_and_a4_incumbent_formal_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            subject_bytes = b"payments-service-v1"
            subject_digest = blobs.seal(blobs.stage(subject_bytes))

            verifier_pub = b"V" * 32
            owner_pub = b"O" * 32
            challenger_pub = b"C" * 32

            # A3 receipts are authenticated with real Ed25519 (the gate fails closed without a configured key).
            a3_sk, a3_pk = ed25519_generate_keypair()
            a3_keys = {"incumbent-verifier-1": a3_pk}
            iso = IsolatedVerifier(
                blobs,
                signer_id="incumbent-verifier-1",
                sign_fn=lambda msg: ed25519_sign(a3_sk, msg),
            )
            scenario = AdverseConditionScenario(
                scenario_id="pay-drop-ack",
                task_class="payments_durable_effect",
                criterion="durable_effect_idempotency",
                fault_description="drop payment gateway ack mid-commit",
            )

            # T101 negative 1 (AT-R03): unit tests green + unrelated external receipt + candidate floor-lower request -> BLOCKED.
            unrelated = iso.verify_subject(
                criterion="logging_format",
                expected_subject_digest=subject_digest,
                driver_id="unrelated",
                driver_fn=lambda _b, _c: (True, "logs ok"),
                guest_runner_fn=lambda _b: {"self_report": "PASS"},
            )
            blocked_missing = evaluate_a3_gate(
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                required_durable_criterion="durable_effect_idempotency",
                unit_tests_passed=True,
                external_receipts=(unrelated,),
                authorized_verifier_ids=frozenset({"incumbent-verifier-1"}),
                verifier_keys=a3_keys,
                candidate_floor_lower_request="downgrade_to_A1",
            )
            self.assertEqual(blocked_missing.status, "BLOCKED")
            self.assertTrue(blocked_missing.floor_override_ignored)

            # T101 negative 2: controlled external failure blocks durable-effect criterion even if guest reports PASS.
            failed_adverse = run_a3_adverse_condition_driver(
                verifier=iso,
                scenario=scenario,
                expected_subject_digest=subject_digest,
                guest_runner_fn=lambda _b: {"self_report": "PASS", "forged_receipt": "fake"},
                adverse_fault_driver_fn=lambda _b, _c: (False, "duplicate debit observed on dropped ack"),
            )
            blocked_fail = evaluate_a3_gate(
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                required_durable_criterion="durable_effect_idempotency",
                unit_tests_passed=True,
                external_receipts=(failed_adverse,),
                authorized_verifier_ids=frozenset({"incumbent-verifier-1"}),
                verifier_keys=a3_keys,
            )
            self.assertEqual(blocked_fail.status, "BLOCKED")

            # T101 positive: adverse driver passes.
            passed_adverse = run_a3_adverse_condition_driver(
                verifier=iso,
                scenario=scenario,
                expected_subject_digest=subject_digest,
                guest_runner_fn=lambda _b: {"self_report": "ok"},
                adverse_fault_driver_fn=lambda _b, _c: (True, "single ledger commit verified under fault"),
            )
            a3_ok = evaluate_a3_gate(
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                required_durable_criterion="durable_effect_idempotency",
                unit_tests_passed=True,
                external_receipts=(passed_adverse,),
                authorized_verifier_ids=frozenset({"incumbent-verifier-1"}),
                verifier_keys=a3_keys,
            )
            self.assertEqual(a3_ok.status, "PASSED")

            # T102: A4 incumbent-controlled verifier + formal evidence + expert approval.
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            trust = TrustCustodian(journal, proj, verify_fn=_fake_verify, require_authenticated_custodian=False)
            trust.enroll_key(
                custodian_id="cust-1",
                key_id="incumbent-verifier-1",
                role="verifier",
                public_key=verifier_pub,
                operation_key="en-v1",
            )
            trust.enroll_key(
                custodian_id="cust-1",
                key_id="expert-owner-1",
                role="owner",
                public_key=owner_pub,
                operation_key="en-o1",
            )
            trust.enroll_key(
                custodian_id="cust-1",
                key_id="challenger-1",
                role="verifier",
                public_key=challenger_pub,
                operation_key="en-c1",
            )

            def make_receipt(rid: str, kid: str, pub: bytes, body: dict) -> WitnessedReceipt:
                msg = b"forgeproof.receipt.v1\x00" + canonical_json(body)
                return WitnessedReceipt(rid, kid, body, _fake_sign(pub, msg), witnessed_seq=1)

            inc_v_rcpt = make_receipt(
                "vr-1",
                "incumbent-verifier-1",
                verifier_pub,
                {"subject_digest": subject_digest, "outcome": "PASS"},
            )
            expert_rcpt = make_receipt(
                "er-1",
                "expert-owner-1",
                owner_pub,
                {"subject_digest": subject_digest, "decision": "APPROVED"},
            )
            self_approved_rcpt = make_receipt(
                "sr-1",
                "challenger-1",
                challenger_pub,
                {"subject_digest": subject_digest, "outcome": "PASS"},
            )
            proof_blob = blobs.seal(blobs.stage(b"tla-proof-transcript"))
            proof = FormalEvidenceArtifact(
                artifact_id="pf-1",
                kind="model_check",
                subject_digest=subject_digest,
                artifact_digest=proof_blob,
                verifier_tool_digest=_sha("tlc"),
                outcome="PASS",
            )
            checker_rcpt = make_receipt(
                "chk-1",
                "incumbent-verifier-1",
                verifier_pub,
                {
                    "subject_digest": subject_digest,
                    "artifact_digest": proof_blob,
                    "verifier_tool_digest": _sha("tlc"),
                    "kind": "model_check",
                    "outcome": "PASS",
                },
            )

            # Hold when challenger tries to verify/approve itself.
            hold_self = evaluate_a4_gate(
                trust_custodian=trust,
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                challenger_id="challenger-1",
                a3_decision=a3_ok,
                required_formal_kinds=frozenset({"model_check"}),
                formal_artifacts=(proof,),
                incumbent_verifier_receipt=self_approved_rcpt,
                expert_approval_receipt=expert_rcpt,
                incumbent_verifier_key_ids=frozenset({"incumbent-verifier-1"}),
            )
            self.assertEqual(hold_self.status, "HOLD")

            # Hold when formal proof or expert approval is missing.
            hold_missing = evaluate_a4_gate(
                trust_custodian=trust,
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                challenger_id="challenger-1",
                a3_decision=a3_ok,
                required_formal_kinds=frozenset({"model_check"}),
                formal_artifacts=(),
                incumbent_verifier_receipt=inc_v_rcpt,
                expert_approval_receipt=None,
                incumbent_verifier_key_ids=frozenset({"incumbent-verifier-1"}),
            )
            self.assertEqual(hold_missing.status, "HOLD")

            # Approved when all independent incumbent controls pass.
            approved = evaluate_a4_gate(
                trust_custodian=trust,
                task_class="payments_durable_effect",
                subject_digest=subject_digest,
                challenger_id="challenger-1",
                a3_decision=a3_ok,
                required_formal_kinds=frozenset({"model_check"}),
                formal_artifacts=(proof,),
                incumbent_verifier_receipt=inc_v_rcpt,
                expert_approval_receipt=expert_rcpt,
                incumbent_verifier_key_ids=frozenset({"incumbent-verifier-1"}),
                blob_store=blobs,
                formal_checker_receipts=(checker_rcpt,),
            )
            self.assertEqual(approved.status, "APPROVED")
            proj.close()

    def test_t103_scoped_source_index_overlay_and_telemetry(self) -> None:
        base = ImmutableScopedSourceIndex(
            "rev-100",
            (
                IndexedSymbol("calc_tax", "a/tax.py", "comp-A", "src-A", "def calc_tax(): return 1"),
                IndexedSymbol("secret_key_fn", "b/keys.py", "comp-B", "src-B", "def secret_key_fn(): ..."),
                IndexedSymbol("dynamic_route", "a/router.py", "comp-A", "src-A", "getattr(mod, name)", "dynamic_unknown"),
            ),
        )
        overlay_1 = base.open_attempt_overlay(
            attempt_id="att-1",
            allowed_compartments=frozenset({"comp-A"}),
            live_active_sources=frozenset({"src-A"}),
        )
        overlay_2 = base.open_attempt_overlay(
            attempt_id="att-2",
            allowed_compartments=frozenset({"comp-A"}),
            live_active_sources=frozenset({"src-A"}),
        )

        # Edit calc_tax ONLY in overlay_1.
        overlay_1.edit_file(
            file_path="a/tax.py",
            compartment="comp-A",
            source_id="src-A",
            updated_symbols=(
                IndexedSymbol("calc_tax", "a/tax.py", "comp-A", "src-A", "def calc_tax(): return 2"),
            ),
        )
        r1 = overlay_1.lookup("calc_tax")
        r2 = overlay_2.lookup("calc_tax")
        self.assertTrue(r1.from_overlay)
        self.assertEqual(r1.entries[0].definition, "def calc_tax(): return 2")
        self.assertFalse(r2.from_overlay)
        self.assertEqual(r2.entries[0].definition, "def calc_tax(): return 1")

        # Compartment B symbol never leaks into Compartment A view.
        self.assertEqual(overlay_1.lookup("secret_key_fn").status, "NOT_FOUND")
        with self.assertRaises(DataScopeViolationError):
            overlay_1.lookup("secret_key_fn", requested_compartment="comp-B")

        # Dynamic edge reports UNKNOWN explicitly and telemetry measures p95 memory & accuracy.
        report = overlay_1.measure_telemetry(
            {
                "calc_tax": "def calc_tax(): return 2",
                "secret_key_fn": None,
                "dynamic_route": "UNKNOWN",
            }
        )
        self.assertEqual(report.unknown_edges_reported, 1)
        self.assertEqual(report.false_positives, 0)
        self.assertEqual(report.accuracy, 1.0)
        self.assertGreater(report.p95_memory_bytes, 0)

    def test_t104_mandatory_rules_restart_and_conflict_clarification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            reg = RuleObligationRegistry(journal)

            reg.register_rule(
                MandatoryRule("R-SEC-1", "repo:core", "auth_check", "require", "Must verify auth token", "sec-owner"),
                operation_key="rule-1",
            )
            reg.record_refactor_grant(
                RoutineRefactorGrant(
                    grant_id="ref-1",
                    scope="repo:core",
                    approved_by="repo-owner",
                    allowed_t2_test_adjustments=("tests/test_mock_helper.py",),
                    contract_unchanged=True,
                ),
                operation_key="grant-1",
            )

            # Simulate restart by instantiating a fresh registry over the same journal.
            restarted_journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            restarted_reg = RuleObligationRegistry(restarted_journal)
            compiled = restarted_reg.compile_obligations("repo:core")
            self.assertEqual(compiled.status, "ACTIVE")
            self.assertEqual(compiled.obligations["auth_check"], "require")
            self.assertEqual(compiled.refactor_grant_id, "ref-1")

            # Candidate cannot self-certify compliance; deleting mandatory assertion fails observation.
            with self.assertRaises(RuleObligationError):
                restarted_reg.record_compliance_observation(
                    observation_id="obs-self",
                    scope="repo:core",
                    subject_digest=_sha("s1"),
                    obligation_key="auth_check",
                    observer_id="cand-1",
                    candidate_id="cand-1",
                    satisfied=True,
                    operation_key="obs-self",
                )
            obs_del = restarted_reg.record_compliance_observation(
                observation_id="obs-del",
                scope="repo:core",
                subject_digest=_sha("s1"),
                obligation_key="auth_check",
                observer_id="verifier-1",
                candidate_id="cand-1",
                satisfied=True,
                deleted_mandatory_assertion=True,
                operation_key="obs-del",
            )
            self.assertFalse(obs_del.satisfied)

            # Conflicting mandatory rules produce a specific CLARIFICATION_HOLD.
            restarted_reg.register_rule(
                MandatoryRule("R-CONFLICT", "repo:core", "auth_check", "forbid", "Conflicting rule", "other-owner"),
                operation_key="rule-conflict",
            )
            conflict_view = restarted_reg.compile_obligations("repo:core")
            self.assertEqual(conflict_view.status, "CLARIFICATION_HOLD")
            self.assertEqual(conflict_view.conflicts, (("auth_check", "R-SEC-1", "R-CONFLICT"),))

    def test_t105_t106_t107_retention_release_matrix_and_conditional_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            proj = AuthorityProjection(root / "p.sqlite3", journal)

            # Set up packets for T105 retention validation.
            now = [100.0]
            clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
            leases = LeaseManager(journal, proj, clock)
            evidence = EvidenceLedger(journal, proj)
            mailbox = JournaledMailbox(journal, proj, leases, evidence)
            reader = FencedMailboxReader(
                journal, proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True
            )
            recipients = RecipientTracker(journal, proj, mailbox)
            gc = PinAndErasureManager(journal, blobs)
            retention = RetentionPolicyController(journal, gc, reader, recipients)

            journal.mint_incarnation("inc-ret-1", reason="boot")
            inc = journal.current_incarnation()
            for task, epoch, principal in (("t-exp", "ep-exp", "alice"), ("t-rev", "ep-rev", "bob")):
                journal.append(
                    "CONTRACT_ADMITTED",
                    task,
                    f"admit:{task}",
                    {
                        "repository": "repo/demo",
                        "principal": principal,
                        "release": "rel-1",
                        "epoch_id": epoch,
                        "deadline": 500,
                        "scope": ["src/a.py"],
                        "criteria": ["c1"],
                    },
                    incarnation=inc,
                )
            proj.replay()
            leases.issue_lease(
                lease_id="l-exp",
                task="t-exp",
                epoch_id="ep-exp",
                workload="w1",
                incarnation=inc,
                generation=1,
                request_deadline_s=400,
                lease_deadline_s=400,
                operation_key="lease-exp",
            )
            leases.issue_lease(
                lease_id="l-rev",
                task="t-rev",
                epoch_id="ep-rev",
                workload="w2",
                incarnation=inc,
                generation=1,
                request_deadline_s=400,
                lease_deadline_s=400,
                operation_key="lease-rev",
            )
            exp_blob = blobs.seal(blobs.stage(b"expired-packet"))
            rev_blob = blobs.seal(blobs.stage(b"revoked-packet"))
            audit_blob = blobs.seal(blobs.stage(b"audit-hold-evidence"))
            erased_bytes = b"pii-source-bytes"
            erased_blob = blobs.seal(blobs.stage(erased_bytes))

            pub_exp = publish_covered(mailbox, 
                task="t-exp",
                packet_id="pkt-exp",
                recipient="alice",
                manifest_blob=exp_blob,
                subject=_sha("subj-exp"),
                expected_trust_revision=proj.trust_revision(),
                expected_contract_version=1,
                expected_plan_version=1,
                expected_evidence_revision=0,
                epoch_id="ep-exp",
                incarnation=inc,
                lease_id="l-exp",
                target_status="MATCHED_AT_OBSERVATION",
                access_until_s=150,
                operation_key="pub-exp",
            )
            self.assertEqual(pub_exp.status, "PUBLISHED")
            pub_rev = publish_covered(mailbox, 
                task="t-rev",
                packet_id="pkt-rev",
                recipient="bob",
                manifest_blob=rev_blob,
                subject=_sha("subj-rev"),
                expected_trust_revision=proj.trust_revision(),
                expected_contract_version=1,
                expected_plan_version=1,
                expected_evidence_revision=0,
                epoch_id="ep-rev",
                incarnation=inc,
                lease_id="l-rev",
                target_status="MATCHED_AT_OBSERVATION",
                access_until_s=500,
                operation_key="pub-rev",
            )
            self.assertEqual(pub_rev.status, "PUBLISHED")
            reader.read_packet(task="t-rev", recipient="bob")
            retention.register_retention(
                object_id="audit-1",
                retention_class="audit_hold",
                digest=audit_blob,
                hold_id="legal-hold-42",
                operation_key="ret-audit",
            )

            # Advance clock past t-exp's access window (150s) and run full T105 drill.
            now[0] = 200.0
            rep = retention.validate_deployment_controls(
                expired_packet_task="t-exp",
                expired_packet_recipient="alice",
                audit_hold_digest=audit_blob,
                erased_source_digest=erased_blob,
                derived_trace_id="trace-derived-from-erased",
                restored_backup_bytes=erased_bytes,
                revoked_packet_task="t-rev",
                revoked_packet_id="pkt-rev",
            )
            self.assertTrue(rep.expired_packet_unreadable)
            self.assertTrue(rep.audit_hold_preserved)
            self.assertTrue(rep.erased_payload_purged_on_restore)
            self.assertTrue(rep.derived_trace_suppressed)
            self.assertTrue(rep.recipient_notices_complete)
            self.assertEqual([n.recipient for n in rep.notices], ["bob"])

            # T106: Release compatibility matrix + excluded entry-point denials + alarms.
            combo = SupportedCombination(
                role="solver",
                profile="managed-haiku-4.5",
                host="ubuntu-24.04-x86_64",
                target="review-mailbox",
                enabled_modes=frozenset({"standard"}),
                required_at_ids=("AT-R01", "AT-F10", "AT-C03"),
                rollback_ref="rel-2026.03",
                rollback_tested=True,
                owner_approved=True,
            )
            matrix = ReleaseCompatibilityMatrix(
                release_id="rel-2026.04",
                combinations=(combo,),
                alarms=(OperationalAlarm("startup_stall_p95_ms", 5000.0, "ms", "page"),),
                prerequisite_evidence=prereqs("rel-2026.04"),
            )
            # Admits supported entry point, explicitly denies excluded modes (AT-F10).
            self.assertEqual(
                matrix.admit_entry_point(
                    role="solver",
                    profile="managed-haiku-4.5",
                    host="ubuntu-24.04-x86_64",
                    target="review-mailbox",
                    mode="standard",
                ),
                combo,
            )
            with self.assertRaises(EntryPointDeniedError):
                matrix.admit_entry_point(
                    role="solver",
                    profile="managed-haiku-4.5",
                    host="ubuntu-24.04-x86_64",
                    target="review-mailbox",
                    mode="lab",
                )
            ready = matrix.evaluate_readiness(
                observed_at_results={"AT-R01": "PASS", "AT-F10": "PASS", "AT-C03": "PASS"},
                observed_metrics={"startup_stall_p95_ms": 1200.0},
            )
            self.assertEqual(ready.status, "READY")
            self.assertTrue(ready.excluded_denials_verified)

            breached = matrix.evaluate_readiness(
                observed_at_results={"AT-R01": "PASS", "AT-F10": "PASS", "AT-C03": "PASS"},
                observed_metrics={"startup_stall_p95_ms": 9500.0},
            )
            self.assertEqual(breached.status, "HOLD")

            # T107: Conditional merge interface disabled by default; enforces exact CAS & verified tree.
            dest = ConditionalMergeDestination(
                journal, repo="org/repo", target_ref="refs/heads/main", initial_oid="base-oid-001"
            )
            verified_tree = _sha("verified-tree-1")
            cand = VerifiedMergeCandidate(
                task_id="task-m1",
                subject_digest=_sha("subj-1"),
                verified_tree_digest=verified_tree,
                expected_prior_oid="base-oid-001",
                candidate_tree_digest=verified_tree,
                receipt_verified=True,
            )
            # Disabled by default without explicit grant.
            r_disabled = dest.conditional_merge(
                grant_id=None, principal="merge-bot", candidate=cand, operation_key="m-dis"
            )
            self.assertEqual(r_disabled.status, "REJECTED_DISABLED")

            # Install enabled destination authority grant.
            dest.install_grant(
                DestinationAuthorityGrant(
                    grant_id="dest-grant-1",
                    repo="org/repo",
                    target_ref="refs/heads/main",
                    authorized_principal="merge-bot",
                    enabled=True,
                )
            )
            # Reject mismatched tree digest.
            bad_tree = VerifiedMergeCandidate(
                task_id="task-m1",
                subject_digest=_sha("subj-1"),
                verified_tree_digest=verified_tree,
                expected_prior_oid="base-oid-001",
                candidate_tree_digest=_sha("unverified-tree"),
                receipt_verified=True,
            )
            r_tree = dest.conditional_merge(
                grant_id="dest-grant-1", principal="merge-bot", candidate=bad_tree, operation_key="m-bad-tree"
            )
            self.assertEqual(r_tree.status, "REJECTED_TREE_MISMATCH")

            # Advance main externally (AT-N06 / AT-X3): CAS fails and emits new verification subject requirement.
            dest.advance_ref_externally("main-advanced-002")
            r_stale = dest.conditional_merge(
                grant_id="dest-grant-1", principal="merge-bot", candidate=cand, operation_key="m-stale"
            )
            self.assertEqual(r_stale.status, "REJECTED_PREDECESSOR_ADVANCED")
            self.assertIsNotNone(r_stale.new_subject_requirement)
            self.assertEqual(r_stale.new_subject_requirement.new_base_oid, "main-advanced-002")

            # Re-verified candidate against new base OID merges cleanly.
            cand_reverified = VerifiedMergeCandidate(
                task_id="task-m1",
                subject_digest=r_stale.new_subject_requirement.required_subject_id,
                verified_tree_digest=_sha("verified-tree-2"),
                expected_prior_oid="main-advanced-002",
                candidate_tree_digest=_sha("verified-tree-2"),
                receipt_verified=True,
            )
            r_ok = dest.conditional_merge(
                grant_id="dest-grant-1", principal="merge-bot", candidate=cand_reverified, operation_key="m-ok"
            )
            self.assertEqual(r_ok.status, "MERGED")
            self.assertEqual(dest.current_oid, r_ok.resulting_oid)
            proj.close()


if __name__ == "__main__":
    unittest.main()
