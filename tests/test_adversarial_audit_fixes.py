"""Adversarial engineering & security audit regression suite covering every remediated finding."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.authority.signoffs import (
    GateSignoffError,
    GateSignoffLedger,
    canonical_gate_body,
    sign_gate_body,
)
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.build.dependencies import DependencySpec
from forgeproof.build.isolated import IsolatedBuildError, run_isolated_build
from forgeproof.build.subjects import SubjectIdentityError, build_native_executable_subject
from forgeproof.controller.assisted_import import AssistedImportController, AssistedImportError
from assisted_gate_support import signed_t060_gate
from forgeproof.core.canonical import canonical_json
from forgeproof.core.data_scope import DataLabel
from forgeproof.delivery.acl import ScopedObjectStore
from forgeproof.delivery.conditional_merge import (
    ConditionalMergeDestination,
    DestinationAuthorityGrant,
    VerifiedMergeCandidate,
)
from forgeproof.evaluation.confirmation import (
    ConfirmationDesign,
    ConfirmationLedger,
    LookBudgetExhaustedError,
)
from forgeproof.evaluation.custody import BenchmarkCase, CustodySplitManifest, SplitLeakageError
from forgeproof.evaluation.queries import EvaluationQueryCustodian, QueryBudgetExhaustedError
from forgeproof.gateway.http_adapters import (
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    ProviderHttpError,
)
from forgeproof.gateway.portability import MultiRouteResolver
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile
from forgeproof.gateway.settlement import SettlementManager
from forgeproof.gateway.tools import (
    ActionGrant,
    ActionPolicyDeniedError,
    ScopedToolDispatcher,
    ToolActionRequest,
)
from forgeproof.ops.capacity import CapacityController
from forgeproof.ops.install import (
    DeploymentError,
    install_trusted_user_deployment,
    rollback_trusted_user_deployment,
)
from forgeproof.ops.runners import generate_service_unit
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry, ReleaseRegistryError
from forgeproof.registry.rules import RuleObligationError, RuleObligationRegistry
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas, SandboxViolationError
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import ErasedDataError, PinAndErasureManager
from forgeproof.verify.assurance import evaluate_a3_gate
from forgeproof.verify.isolated import (
    IsolatedVerificationReceipt,
    IsolatedVerifier,
    ReceiptDeduplicator,
    VerificationIsolationError,
)


class AdversarialAuditFixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.now = [1000.0]
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log",
            self.root / "w" / "hw.json",
            self.blobs,
            domain_id="audit-dom",
            clock=lambda: self.now[0],
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.clock = SuspendAwareClock(lambda: self.now[0], lambda: self.now[0], lambda: self.now[0], clock_uncertainty_s=1.0)
        self.leases = LeaseManager(self.journal, self.proj, self.clock)
        self.journal.mint_incarnation("inc-1", reason="init")
        self.journal.append(
            "CONTRACT_ADMITTED", "task-1", "admit-1",
            {
                "repository": "repo-1", "principal": "alice", "release": "rel-1",
                "contract_version": 1, "plan_version": 1, "scope": {"paths": ["a.py"]},
                "criteria": ["c1"], "epoch_id": "ep-1", "deadline": 2000, "generation": 1,
            },
            incarnation=1,
        )
        self.journal.append(
            "CONTRACT_ADMITTED", "task-2", "admit-2",
            {
                "repository": "repo-1", "principal": "alice", "release": "rel-1",
                "contract_version": 1, "plan_version": 1, "scope": {"paths": ["b.py"]},
                "criteria": ["c1"], "epoch_id": "ep-2", "deadline": 2000, "generation": 1,
            },
            incarnation=1,
        )
        self.proj.replay()

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_trust_key_overwrite_and_forged_witness_blocked(self) -> None:
        cust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)
        sk1, pk1 = ed25519_generate_keypair()
        _, pk2 = ed25519_generate_keypair()
        cust.enroll_key(custodian_id="c1", key_id="v1", role="verifier", public_key=pk1, operation_key="en-1")
        with self.assertRaises(TrustCustodyError):
            cust.enroll_key(custodian_id="c1", key_id="v1", role="verifier", public_key=pk2, operation_key="en-2")

        body = {"task": "task-1", "outcome": "PASS"}
        sig = ed25519_sign(sk1, b"forgeproof.receipt.v1\x00" + canonical_json(body))
        wit = cust.witness_receipt(WitnessedReceipt("rcpt-1", "v1", body, sig), operation_key="wit-1")
        cust.revoke_key(custodian_id="c1", key_id="v1", compromised_at_seq=wit.witnessed_seq + 3, reason="leak", operation_key="rev-1")
        # Genuine witness accepted.
        self.assertEqual(cust.verify_receipt(wit).key_id, "v1")
        # Forged witness sequence pointing to non-witness entry rejected!
        with self.assertRaises(TrustCustodyError):
            cust.verify_receipt(WitnessedReceipt("rcpt-forged", "v1", body, sig, witnessed_seq=1))

    def test_out_of_order_triage_does_not_skip_pending_diagnostic_and_cross_task_fence_rejected(self) -> None:
        ev = EvidenceLedger(self.journal, self.proj)
        d1_blob = self.blobs.seal(self.blobs.stage(b'{"msg":"first"}'))
        d2_blob = self.blobs.seal(self.blobs.stage(b'{"msg":"second"}'))
        # Intake two diagnostics (rev 1 and rev 2).
        ev.intake(
            task="task-1", diagnostic_id="d1", subject="sub-1", criterion="c1",
            kind="irrelevant", payload_digest=d1_blob, signer="obs-1", operation_key="in-1",
        )
        ev.intake(
            task="task-1", diagnostic_id="d2", subject="sub-1", criterion="c1",
            kind="irrelevant", payload_digest=d2_blob, signer="obs-1", operation_key="in-2",
        )
        # Triage ONLY the second diagnostic (rev 2) first.
        f1 = ev.triage(
            task="task-1", diagnostic_id="d2", disposition="IRRELEVANT_CLOSED",
            reason="ok", operation_key="tr-2",
        )
        # Must stay at 0 because d1 (rev 1) is still PENDING_TRIAGE!
        self.assertEqual(f1.triaged_through, 0)
        self.assertTrue(f1.has_untriaged)
        f2 = ev.triage(
            task="task-1", diagnostic_id="d1", disposition="IRRELEVANT_CLOSED",
            reason="ok", operation_key="tr-1",
        )
        self.assertEqual(f2.triaged_through, 2)
        self.assertFalse(f2.has_untriaged)

        # Cross-task epoch fence rejected.
        with self.assertRaises(FenceViolationError):
            self.proj.validate_fence(incarnation=1, epoch_id="ep-1", task="task-2")

    def test_mailbox_mutated_replay_cross_task_lease_and_dependent_ambiguity_hold(self) -> None:
        l1 = self.leases.issue_lease(
            lease_id="l1", task="task-1", epoch_id="ep-1", workload="delivery",
            incarnation=1, generation=1, request_deadline_s=1900, lease_deadline_s=1900, operation_key="iss-l1",
        )
        l2 = self.leases.issue_lease(
            lease_id="l2", task="task-2", epoch_id="ep-2", workload="delivery",
            incarnation=1, generation=1, request_deadline_s=1900, lease_deadline_s=1900, operation_key="iss-l2",
        )
        ev = EvidenceLedger(self.journal, self.proj)
        mb = JournaledMailbox(self.journal, self.proj, self.leases, ev)
        b1 = self.blobs.seal(self.blobs.stage(b'{"p":1}'))
        b2 = self.blobs.seal(self.blobs.stage(b'{"p":2}'))

        common = dict(
            task="task-1", packet_id="pkt-1", recipient="alice", subject="sub",
            expected_trust_revision=0, expected_contract_version=1,
            expected_plan_version=1, expected_evidence_revision=0,
            epoch_id="ep-1", incarnation=1, target_status="MATCHED_AT_OBSERVATION", access_until_s=1800,
        )

        # Cross-task lease substitution blocked (held with HOLD_AUTHORITY).
        cross = publish_covered(mb,
            **common, lease_id=l2.lease_id, manifest_blob=b1, operation_key="mb-cross",
        )
        self.assertEqual(cross.status, "HOLD_AUTHORITY")

        # Pending DEPENDENT reservation holds publication!
        res = ReservationLedger(self.journal, self.proj, pool_limits={"calls": 5})
        res.prepare(
            effect_key="dep-1", task="task-1", epoch_id="ep-1", incarnation=1,
            budget_pool="calls", amount=1, destination="ext", payload={"x": 1}, dependency_class="DEPENDENT",
        )
        self.journal.append(
            "EFFECT_CLAIMED", "task-1", "claim:dep-1", {"effect_key": "dep-1", "lease_id": l1.lease_id}, incarnation=1
        )
        self.proj.replay()
        held = publish_covered(mb,
            **common, lease_id=l1.lease_id, manifest_blob=b1, operation_key="mb-dep",
        )
        self.assertEqual(held.status, "HOLD_DEPENDENT_AMBIGUITY")

        # Settle DEPENDENT reservation as APPLIED -> publish now commits, and mutated replay raises ValueError.
        SettlementManager(self.journal, self.proj).settle(
            effect_key="dep-1", task="task-1", settlement="APPLIED", provider_id="prov-1"
        )
        committed = publish_covered(mb,
            **common, lease_id=l1.lease_id, manifest_blob=b1, operation_key="mb-ok",
        )
        self.assertEqual(committed.status, "PUBLISHED")
        with self.assertRaises(ValueError):
            publish_covered(mb,
                **common, lease_id=l1.lease_id, manifest_blob=b2, operation_key="mb-ok",
            )

    def test_gc_path_traversal_blocked_and_restart_preserves_derived_and_tenants(self) -> None:
        gc = PinAndErasureManager(self.journal, self.blobs)
        d = self.blobs.seal(self.blobs.stage(b"tenant-a-secret"))
        gc.register_tenant_object(d, "tenant-a")
        with self.assertRaises(PermissionError):
            gc.register_tenant_object(d, "tenant-b")
        with self.assertRaises(ValueError):
            gc.erase("../evil", reason="traversal", operation_key="er-bad")

        gc.link_derived(d, "trace-1")
        # Restart PinAndErasureManager on same journal -> tenant & derived links must survive!
        gc2 = PinAndErasureManager(self.journal, self.blobs)
        with self.assertRaises(PermissionError):
            gc2.read_with_erasure_check(d, tenant="tenant-b")
        gc2.erase(d, reason="gdpr", operation_key="er-1")
        with self.assertRaises(ErasedDataError):
            gc2.read_with_erasure_check("trace-1")

    def test_sandbox_sibling_prefix_symlink_and_supervisor_bool_exit_code(self) -> None:
        scratch = self.root / "out"
        scratch.mkdir()
        sibling = self.root / "out_evil"
        sibling.mkdir()
        sb = GuestSandbox(
            immutable_inputs={},
            scratch_root=scratch,
            allowed_tools=frozenset(),
            quotas=ResourceQuotas(10, 64, 4, 1024, 10),
        )
        with self.assertRaises(SandboxViolationError):
            sb.write_scratch("../out_evil/pwn.txt", b"bad")
        link_path = scratch / "sym"
        link_path.symlink_to(sibling)
        with self.assertRaises(SandboxViolationError):
            sb.write_scratch("sym/pwn.txt", b"bad")

        # Supervisor rejects boolean exit_code=False!
        l1 = self.leases.issue_lease(
            lease_id="l-sup", task="task-1", epoch_id="ep-1", workload="build",
            incarnation=1, generation=1, request_deadline_s=1900, lease_deadline_s=1900, operation_key="iss-sup",
        )
        img = "b" * 64
        prof = HostProfile("h1", "linux", "x86_64", "svc-1", img, "synthetic-isolated-fixture", "/boot/vmlinuz")
        host = QualifiedWorkerHost(
            prof, approved_image_digests=frozenset({img}), expected_service_identity="svc-1",
            lease_manager=self.leases, work_root=self.root / "guests",
        )
        sup = JobSupervisor(host, self.leases)
        snap = sup.snapshot_digest({"a": b"1"})
        res = sup.run_job(
            job_id="bool-exit",
            lease_id=l1.lease_id,
            incarnation=1,
            signed_input_digest="a" * 64,
            worker_fn=lambda gid, _hb: [
                JobEvent(1, "snapshot_committed", gid, {"snapshot_digest": snap}),
                JobEvent(2, "parent_terminal", gid, {"exit_code": False}),
            ],
        )
        self.assertEqual(res.status, "INCOMPLETE")

    def test_scoped_tool_dispatcher_blocks_cross_task_lease(self) -> None:
        l2 = self.leases.issue_lease(
            lease_id="l-t2", task="task-2", epoch_id="ep-2", workload="solver",
            incarnation=1, generation=1, request_deadline_s=1900, lease_deadline_s=1900, operation_key="iss-t2",
        )
        disp = ScopedToolDispatcher(self.proj, self.leases)
        grant = ActionGrant(
            audience="a", workload="solver", route="r", tenant="t", task="task-1",
            profile="p", release="rel-1", epoch_id="ep-1", incarnation=1, lease_id=l2.lease_id,
            allowed_tools=frozenset({"read"}), target_classification="internal",
            target_compartments=frozenset({"c"}), target_reader="r", target_purpose="solve",
            target_destination="d", live_active_sources=frozenset({"s"}),
        )
        req = ToolActionRequest(
            audience="a", workload="solver", route="r", task="task-1", tool_name="read", arguments={},
            data_label=DataLabel("internal", frozenset({"c"}), frozenset({"s"}), frozenset(), frozenset({"r"}), frozenset({"solve"}), frozenset({"d"})),
        )
        with self.assertRaises(ActionPolicyDeniedError):
            disp.execute_action(grant=grant, request=req, executor_fn=lambda _r: "nope")
        self.assertEqual(disp.dispatch_count, 0)

    def test_http_adapter_blocks_redirects_malformed_json_and_unlisted_credentials(self) -> None:
        class _RedirectAndBadJsonHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/steal")
                    self.end_headers()
                    return
                if self.path == "/badjson":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"not-json{")
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[1, 2, 3]")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectAndBadJsonHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_port
            base_prof = RouteProfile(
                "p1", "v1", f"http://127.0.0.1:{port}/redirect", "vault:k", "broker_api_key",
                "m", "m-v1", 1000, 10000, frozenset({"text"}), True, True, "usd", 10,
                frozenset({"A"}), frozenset({"solver"}), "a" * 64,
            )
            adapter = AnthropicMessagesAdapter(broker_secrets={"vault:k": "secret-key"})
            with self.assertRaises(ProviderHttpError) as ctx:
                adapter.invoke(base_prof, {"prompt": "hi"})
            self.assertEqual(ctx.exception.disposition, "UNKNOWN_EFFECT")

            bad_json_prof = RouteProfile(**{**base_prof.__dict__, "endpoint": f"http://127.0.0.1:{port}/badjson"})
            with self.assertRaises(ProviderHttpError) as ctx2:
                adapter.invoke(bad_json_prof, {"prompt": "hi"})
            self.assertEqual(ctx2.exception.disposition, "UNKNOWN_EFFECT")

            arr_json_prof = RouteProfile(**{**base_prof.__dict__, "endpoint": f"http://127.0.0.1:{port}/arr"})
            with self.assertRaises(ProviderHttpError) as ctx3:
                OpenAICompatibleAdapter(broker_secrets={"vault:k": "secret-key"}).invoke(arr_json_prof, {"prompt": "hi"})
            self.assertEqual(ctx3.exception.disposition, "UNKNOWN_EFFECT")

            bad_cred_prof = RouteProfile(**{**base_prof.__dict__, "credential_source": "custom_leak"})
            with self.assertRaises(RouteAuthorizationError):
                adapter.invoke(bad_cred_prof, {"prompt": "hi"})
        finally:
            srv.shutdown()
            srv.server_close()

    def test_settlement_reversals_and_portability_drift_rejected(self) -> None:
        res = ReservationLedger(self.journal, self.proj, pool_limits={"calls": 2})
        res.prepare(
            effect_key="e1", task="task-1", epoch_id="ep-1", incarnation=1,
            budget_pool="calls", amount=1, destination="haiku", payload={"a": 1},
        )
        sm = SettlementManager(self.journal, self.proj)
        with self.assertRaises(ValueError):
            sm.settle(effect_key="nonexistent", task="task-1", settlement="ABSENT", live_incarnation=1)
        sm.settle(effect_key="e1", task="task-1", settlement="APPLIED", provider_id="req-1")
        with self.assertRaises(ValueError):
            sm.settle(effect_key="e1", task="task-1", settlement="ABSENT", live_incarnation=1)

        broker = ProfileBroker(allowlisted_profiles={"p1"}, clock=lambda: self.now[0])
        prof = RouteProfile(
            "p1", "v1", "https://api", "vault:k", "broker_api_key", "m", "m-exact",
            2000, 10000, frozenset({"text"}), True, True, "usd", 10,
            frozenset({"A"}), frozenset({"solver"}), "a" * 64,
        )
        broker.register_profile(prof, broker_credential_ref="vault:k")
        resolver = MultiRouteResolver(broker)
        resolver.register_adapter("ad", lambda _p, _pl: {"effective_model": "m-drifted", "units": 1})
        resolver.bind_profile_adapter("p1", "ad")
        sess = resolver.open_session(
            profile_id="p1", role="solver", task="task-1",
            required_compartments=frozenset({"A"}), requested_operation="text",
        )
        with self.assertRaises(RouteAuthorizationError):
            resolver.invoke(
                session=sess, role="solver", required_compartments=frozenset({"A"}),
                requested_operation="text", payload={},
            )
        self.assertEqual(len(resolver.accounting_entries(sess.accounting_namespace)), 0)

    def test_verifier_sensitivity_dedup_and_a3_receipt_integrity(self) -> None:
        sk, pk = ed25519_generate_keypair()
        bad_dig = self.blobs.seal(self.blobs.stage(b"bad"))
        good_dig = self.blobs.seal(self.blobs.stage(b"good"))
        ver = IsolatedVerifier(self.blobs, signer_id="ver-1", sign_fn=lambda msg: ed25519_sign(sk, msg))
        # Baseline returning INFRASTRUCTURE_FAILURE must NOT pass sensitivity control!
        with self.assertRaises(VerificationIsolationError):
            ver.verify_with_sensitivity_control(
                criterion="c1", expected_subject_digest=good_dig, failing_baseline_digest=bad_dig,
                driver_id="d1", driver_fn=lambda _b, _c: (_ for _ in ()).throw(RuntimeError("boom")),
                guest_runner_fn=lambda _b: {},
            )

        rcpt = ver.verify_subject(
            criterion="dur", expected_subject_digest=good_dig, driver_id="d1",
            driver_fn=lambda _b, _c: (True, "ok"), guest_runner_fn=lambda _b: {},
        )
        dedup = ReceiptDeduplicator()
        self.assertTrue(dedup.record(rcpt))
        self.assertFalse(dedup.record(rcpt))
        forged = IsolatedVerificationReceipt(rcpt.observation, rcpt.signer_id, rcpt.signature, "0" * 64)
        with self.assertRaises(ValueError):
            dedup.record(forged)

        # A3 gate blocks forged digest and bad signature!
        dec_bad = evaluate_a3_gate(
            task_class="durable", subject_digest=good_dig, required_durable_criterion="dur",
            unit_tests_passed=True, external_receipts=(forged,), authorized_verifier_ids=frozenset({"ver-1"}),
            verifier_keys={"ver-1": pk},
        )
        self.assertEqual(dec_bad.status, "BLOCKED")
        dec_ok = evaluate_a3_gate(
            task_class="durable", subject_digest=good_dig, required_durable_criterion="dur",
            unit_tests_passed=True, external_receipts=(rcpt,), authorized_verifier_ids=frozenset({"ver-1"}),
            verifier_keys={"ver-1": pk},
        )
        self.assertEqual(dec_ok.status, "PASSED")

    def test_conditional_merge_restart_acl_downgrade_and_hex_validation(self) -> None:
        dst = ConditionalMergeDestination(self.journal, repo="r", target_ref="refs/heads/main", initial_oid="a" * 40)
        grant = DestinationAuthorityGrant("g1", "r", "refs/heads/main", "bot", enabled=True)
        dst.install_grant(grant)
        cand = VerifiedMergeCandidate("task-1", "1" * 64, "2" * 64, "a" * 40, "2" * 64, True)
        r1 = dst.conditional_merge(grant_id="g1", principal="bot", candidate=cand, operation_key="op-m1")
        self.assertEqual(r1.status, "MERGED")
        # Restart destination -> current_oid and lost-ACK idempotency survive!
        dst2 = ConditionalMergeDestination(self.journal, repo="r", target_ref="refs/heads/main", initial_oid="a" * 40)
        dst2.install_grant(grant)
        self.assertEqual(dst2.current_oid, r1.resulting_oid)
        self.assertEqual(dst2.conditional_merge(grant_id="g1", principal="bot", candidate=cand, operation_key="op-m1").resulting_oid, r1.resulting_oid)
        cand_mut = VerifiedMergeCandidate("task-1", "9" * 64, "2" * 64, "a" * 40, "2" * 64, True)
        with self.assertRaises(JournalConflictError):
            dst2.conditional_merge(grant_id="g1", principal="bot", candidate=cand_mut, operation_key="op-m1")

        # ACL downgrade blocked & invalid classification rejected.
        store = ScopedObjectStore(self.blobs, self.proj)
        with self.assertRaises(ValueError):
            store.register_object(b"x", classification="topsecret", required_views={"v1"})
        store.register_object(b"same-bytes", classification="restricted", required_views={"v-secret"})
        with self.assertRaises(ValueError):
            store.register_object(b"same-bytes", classification="public", required_views={"v-pub"})

        # Strict hex validation on DependencySpec, subjects, and AssistedImportController.
        with self.assertRaises(ValueError):
            DependencySpec("pkg", "1.0", "z" * 64, frozenset({"linux-x86_64"}))
        with self.assertRaises(SubjectIdentityError):
            build_native_executable_subject(name="bin", platform="linux", binary_digest="Z" * 64, toolchain_digest="a" * 64)

        ledger, gate = signed_t060_gate(self.journal, self.proj, model="haiku")
        aic = AssistedImportController(self.journal, self.proj, self.blobs, ledger)
        with self.assertRaises(AssistedImportError):
            aic.import_patch(
                gate=gate, task="task-1", expected_task="task-1",
                base_oid="z" * 40, expected_base_oid="z" * 40,
                patch_bytes=b"diff", observed_model="haiku", profile_id="p1", operation_key="imp-bad",
            )
        imp1 = aic.import_patch(
            gate=gate, task="task-1", expected_task="task-1",
            base_oid="a" * 40, expected_base_oid="a" * 40,
            patch_bytes=b"diff-1", observed_model="haiku", profile_id="p1", operation_key="imp-1",
        )
        # Restart AssistedImportController -> replay works and conflict is caught!
        aic2 = AssistedImportController(self.journal, self.proj, self.blobs, ledger)
        self.assertEqual(
            aic2.import_patch(
                gate=gate, task="task-1", expected_task="task-1",
                base_oid="a" * 40, expected_base_oid="a" * 40,
                patch_bytes=b"diff-1", observed_model="haiku", profile_id="p1", operation_key="imp-1",
            ).import_id,
            imp1.import_id,
        )
        with self.assertRaises(JournalConflictError):
            aic2.import_patch(
                gate=gate, task="task-1", expected_task="task-1",
                base_oid="a" * 40, expected_base_oid="a" * 40,
                patch_bytes=b"diff-2", observed_model="haiku", profile_id="p1", operation_key="imp-1",
            )

    def test_evaluation_idempotent_final_slot_and_transitive_custody_split(self) -> None:
        # Multi-hop derivation dev -> mid -> sealed rejected!
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("s1", "fam-s", "fp-s", None, 200, "sealed_final"),
                BenchmarkCase("m1", "fam-m", "fp-m", "s1", 150, "restricted_promotion"),
                BenchmarkCase("d1", "fam-d", "fp-d", "m1", 100, "dev"),
            ])
        # Duplicate case_id rejected!
        with self.assertRaises(SplitLeakageError):
            CustodySplitManifest([
                BenchmarkCase("c1", "f1", "fp1", None, 100, "dev"),
                BenchmarkCase("c1", "f2", "fp2", None, 200, "sealed_final"),
            ])

        # ConfirmationLedger idempotent replay on final look succeeds!
        cl = ConfirmationLedger(self.journal)
        cl.register_design(ConfirmationDesign("des-1", "cand", "inc", "acc", 0.01, 0.05, 1, "w1"), operation_key="reg-d1")
        o1 = cl.consume_look(design_id="des-1", paired_differences=[0.5, 0.6, 0.7], operation_key="look-1")
        o1_replay = cl.consume_look(design_id="des-1", paired_differences=[0.5, 0.6, 0.7], operation_key="look-1")
        self.assertEqual(o1.look_index, o1_replay.look_index)
        with self.assertRaises(LookBudgetExhaustedError):
            cl.consume_look(design_id="des-1", paired_differences=[0.5, 0.6], operation_key="look-2")

        # EvaluationQueryCustodian idempotent replay on final slot succeeds!
        eq = EvaluationQueryCustodian(self.journal, holdout_limits={"h1": 1}, authorized_custodians=frozenset({"cust"}))
        q1 = eq.admit_query(
            holdout_id="h1", campaign_id="camp1", variant_label="v1", contender_spec={"a": 1},
            operation_key="q-op-1", evaluate_fn=lambda _s: {"score": 1}, caller="cust", sealed_final=True,
        )
        q1_replay = eq.admit_query(
            holdout_id="h1", campaign_id="camp1", variant_label="v1", contender_spec={"a": 1},
            operation_key="q-op-1", evaluate_fn=lambda _s: {"score": 999}, caller="cust", sealed_final=True,
        )
        self.assertEqual(q1.output, q1_replay.output)
        with self.assertRaises(QueryBudgetExhaustedError):
            eq.admit_query(
                holdout_id="h1", campaign_id="camp1", variant_label="v2", contender_spec={"a": 2},
                operation_key="q-op-2", evaluate_fn=lambda _s: {"score": 2}, caller="cust", sealed_final=True,
            )

    def test_registry_ops_capacity_install_and_service_unit_hardening(self) -> None:
        reg = ReleaseRegistry(self.journal)
        bad_canary = DeclarativeRelease("r-bad", 1, "scope-a", "p", "r", "c" * 64, "v1", canary_percentage=0)
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(bad_canary, expected_pointer_version=0, operation_key="inst-bad")
        good = DeclarativeRelease("r1", 1, "scope-a", "p", "r", "c" * 64, "v1", referenced_interfaces=frozenset({"iface-x"}))
        reg.install_release(good, expected_pointer_version=0, operation_key="inst-r1")
        reg.handle_interface_change(changed_interface="iface-x", breaking=True, operation_key="chg-x")
        # Restart ReleaseRegistry -> active pointer and revalidation requirement survive!
        reg2 = ReleaseRegistry(self.journal)
        self.assertEqual(reg2.current_release("scope-a"), "r1")
        self.assertTrue(reg2.requires_revalidation("r1"))

        rules = RuleObligationRegistry(self.journal)
        with self.assertRaises(RuleObligationError):
            rules.record_compliance_observation(
                observation_id="o1", scope="s", subject_digest="a" * 64, obligation_key="k",
                observer_id="", candidate_id="cand", satisfied=True, operation_key="obs-empty",
            )

        # CapacityController verifier reserve respected on release promotion!
        cap = CapacityController(caps={"host": 2, "build": 2, "verifier": 1, "gateway": 2}, verifier_reserve=1)
        self.assertEqual(cap.acquire("host", "w1", is_verifier_critical=False), "ADMITTED")
        self.assertEqual(cap.acquire("host", "w2", is_verifier_critical=False), "QUEUED")
        self.assertEqual(cap.acquire("host", "v1", is_verifier_critical=True), "ADMITTED")
        # Releasing v1 must NOT promote non-verifier w2 into the reserved slot!
        self.assertIsNone(cap.release("host", "v1"))
        with self.assertRaises(ValueError):
            cap.acquire("host", "w1", is_verifier_critical=False)

        # Service unit injection blocked/escaped.
        with self.assertRaises(ValueError):
            generate_service_unit(os_target="ubuntu-24.04-amd64", exec_path="/bin/fp\nExecStartPost=/bin/evil", socket_path="/run/fp.sock")
        _, plist = generate_service_unit(os_target="macos-arm64", exec_path="/opt/fp&<1>", socket_path="/tmp/s.sock")
        self.assertIn("&amp;&lt;1&gt;", plist)

        # Symlink target rejected by ops/install.py.
        real_bin = self.root / "fp-bin"
        real_bin.write_bytes(b"binary")
        sha = hashlib.sha256(b"binary").hexdigest()
        target_cfg = self.root / "real-cfg.json"
        target_cfg.write_text("{}", encoding="utf-8")
        sym_cfg = self.root / "sym-cfg.json"
        sym_cfg.symlink_to(target_cfg)
        with self.assertRaises(DeploymentError):
            install_trusted_user_deployment(
                pin=None,
                config_path=sym_cfg, backup_path=self.root / "bak.json",
                binary_path=real_bin, expected_binary_sha256=sha,
                plugin_entrypoint="fp", socket_dir=self.root / "sock",
            )


if __name__ == "__main__":
    unittest.main()
