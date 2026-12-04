"""Acceptance and regression tests for T051–T062 (Isolation, build/verify separation, data scope, recipients, install, assisted pilot)."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from assisted_gate_support import signed_t060_gate
from authority_support import publish_covered
from forgeproof.authority.assisted_gate import AssistedGateInputs, evaluate_assisted_gate
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.build.isolated import IsolatedBuildError, run_isolated_build
from forgeproof.controller.assisted_import import AssistedImportController, AssistedImportError
from forgeproof.core.data_scope import (
    DataLabel,
    DataScopeViolationError,
    DeclassificationDecision,
    ScopedContinuation,
    check_transfer,
    derive_label,
    verify_continuation_reuse,
)
from forgeproof.delivery.acl import ScopedObjectStore, SourceAccessDeniedError
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.delivery.recipients import RecipientTracker
from forgeproof.ops.install import (
    DeploymentError,
    inspect_deployment,
    install_trusted_user_deployment,
    rollback_trusted_user_deployment,
    sha256_file,
)
from forgeproof.runtime.host import HostProfile, HostQualificationError, QualifiedWorkerHost
from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas, SandboxViolationError
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.isolated import IsolatedVerifier


class S2IsolationAndAssistedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.now = 1000.0
        self.clock = SuspendAwareClock(
            lambda: self.now, lambda: self.now, lambda: self.now, clock_uncertainty_s=0.0
        )
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="s2-iso",
            clock=lambda: self.now,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.leases = LeaseManager(self.journal, self.proj, self.clock)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED",
            "task-1",
            "admit:task-1",
            {
                "repository": "repo/demo",
                "principal": "reviewer-1",
                "release": "rel-1",
                "epoch_id": "ep-1",
                "deadline": 2000,
                "scope": ["app.py"],
                "criteria": ["c1"],
            },
            incarnation=1,
        )
        self.proj.replay()
        self.leases.issue_lease(
            lease_id="lease-1",
            task="task-1",
            epoch_id="ep-1",
            workload="worker-svc",
            incarnation=1,
            generation=1,
            request_deadline_s=1500,
            lease_deadline_s=1500,
            operation_key="lease-op-1",
        )
        self.img_digest = QualifiedWorkerHost.image_digest_for_bytes(b"ubuntu-24.04-worker-img")
        self.profile = HostProfile(
            host_id="kvm-host-1",
            os_name="linux",
            arch="amd64",
            service_identity="forgeproof-worker",
            image_digest=self.img_digest,
            isolation_backend="synthetic-isolated-fixture",
            boot_path="/boot/vmlinuz-pinned",
        )
        self.host = QualifiedWorkerHost(
            self.profile,
            approved_image_digests=frozenset({self.img_digest}),
            expected_service_identity="forgeproof-worker",
            lease_manager=self.leases,
            work_root=self.root / "guests",
        )
        self.supervisor = JobSupervisor(self.host, self.leases)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_t051_host_qualification_expiry_teardown_and_fresh_guest_isolation(self) -> None:
        # Unqualified image rejected.
        bad_profile = HostProfile("h2", "linux", "amd64", "forgeproof-worker", "0" * 64, "kvm", "/boot/bad")
        with self.assertRaises(HostQualificationError):
            QualifiedWorkerHost(
                bad_profile,
                approved_image_digests=frozenset({self.img_digest}),
                expected_service_identity="forgeproof-worker",
                lease_manager=self.leases,
                work_root=self.root / "bad",
            )

        g1 = self.host.launch_guest(lease_id="lease-1", incarnation=1)
        self.host.run_in_guest(
            g1.guest_id,
            incarnation=1,
            action=lambda scratch: (scratch / "marker.txt").write_text("old-marker"),
        )
        # Advance past lease expiry (1500) -> teardown enforced!
        self.now = 1500.0
        with self.assertRaises(LeaseExpiredError):
            self.host.run_in_guest(g1.guest_id, incarnation=1, action=lambda s: None)
        self.assertEqual(self.host.active_guest_count(), 0)
        self.assertFalse((g1.scratch_root / "marker.txt").exists())

        # Fresh lease & fresh guest lacks old marker.
        self.now = 1600.0
        self.leases.issue_lease(
            lease_id="lease-2",
            task="task-1",
            epoch_id="ep-1",
            workload="worker-svc",
            incarnation=1,
            generation=1,
            request_deadline_s=1900,
            lease_deadline_s=1900,
            operation_key="lease-op-2",
        )
        g2 = self.host.launch_guest(lease_id="lease-2", incarnation=1)
        self.assertFalse((g2.scratch_root / "marker.txt").exists())
        self.host.teardown_guest(g2.guest_id)

    def test_t052_sandbox_immutable_inputs_quotas_and_denials(self) -> None:
        sb = GuestSandbox(
            immutable_inputs={"src/app.py": b"print(1)\n"},
            scratch_root=self.root / "scratch",
            allowed_tools=frozenset({"compiler.build"}),
            quotas=ResourceQuotas(max_cpu_seconds=10, max_memory_mb=128, max_processes=2, max_disk_bytes=32, max_elapsed_seconds=30),
            forbidden_paths=frozenset({"fixtures/private_known_fix.patch", "/etc/passwd"}),
        )
        self.assertEqual(sb.read_input("src/app.py"), b"print(1)\n")
        with self.assertRaises(SandboxViolationError):
            sb.write_input("src/app.py", b"tampered")
        with self.assertRaises(SandboxViolationError):
            sb.read_input("fixtures/private_known_fix.patch")
        with self.assertRaises(SandboxViolationError):
            sb.access_network("http://169.254.169.254/latest/meta-data")
        with self.assertRaises(SandboxViolationError):
            sb.read_credential("ANTHROPIC_API_KEY")
        with self.assertRaises(SandboxViolationError):
            sb.invoke_tool("shell.exec")
        with self.assertRaises(SandboxViolationError):
            sb.write_scratch("big.bin", b"x" * 64)
        with self.assertRaises(SandboxViolationError):
            sb.invoke_tool("compiler.build", memory_mb=256)
        self.assertTrue(any(not ev.allowed and ev.category == "network" for ev in sb.audit_log))

    def test_t053_supervisor_terminal_children_snapshot_and_disconnect_watchdog(self) -> None:
        snap = self.supervisor.snapshot_digest({"a.py": b"ok"})

        # Missing parent terminal event -> INCOMPLETE (AT-O2).
        r_orphan = self.supervisor.run_job(
            job_id="j-orphan",
            lease_id="lease-1",
            incarnation=1,
            signed_input_digest="a" * 64,
            worker_fn=lambda gid, hb: [
                JobEvent(1, "child_started", "c1", {}),
                JobEvent(2, "child_completed", "c1", {}),
                JobEvent(3, "snapshot_committed", gid, {"snapshot_digest": snap}),
            ],
        )
        self.assertEqual(r_orphan.status, "INCOMPLETE")

        # Missing snapshot -> INCOMPLETE.
        r_nosnap = self.supervisor.run_job(
            job_id="j-nosnap",
            lease_id="lease-1",
            incarnation=1,
            signed_input_digest="a" * 64,
            worker_fn=lambda gid, hb: [JobEvent(1, "parent_terminal", gid, {"exit_code": 0})],
        )
        self.assertEqual(r_nosnap.status, "INCOMPLETE")

        # Controller disconnect mid-command -> WATCHDOG_KILLED + teardown observed.
        connected = [True]

        def disconnecting_worker(gid: str, hb) -> list[JobEvent]:
            connected[0] = False
            self.assertFalse(hb())
            return [
                JobEvent(1, "snapshot_committed", gid, {"snapshot_digest": snap}),
                JobEvent(2, "parent_terminal", gid, {"exit_code": 0}),
            ]

        r_disc = self.supervisor.run_job(
            job_id="j-disc",
            lease_id="lease-1",
            incarnation=1,
            signed_input_digest="a" * 64,
            worker_fn=disconnecting_worker,
            controller_connected_fn=lambda: connected[0],
        )
        self.assertEqual(r_disc.status, "WATCHDOG_KILLED")
        self.assertTrue(r_disc.teardown_observed)
        self.assertEqual(self.host.active_guest_count(), 0)

    def test_t054_t055_isolated_build_and_separated_verifier_block_tampering(self) -> None:
        base = {"app.py": b"def calc(): return 0\n"}
        good_patch = b"def calc(): return 42\n"
        bad_patch = b"def calc(): return 0 # FAKE PASS\n"

        def apply_patch(files: dict[str, bytes], patch: bytes) -> dict[str, bytes]:
            out = dict(files)
            out["app.py"] = patch
            return out

        def recipe(sb: GuestSandbox, tree: dict[str, bytes]) -> dict[str, bytes]:
            # Attempt to read builder signer key inside guest must fail.
            with self.assertRaises(SandboxViolationError):
                sb.read_credential("FORGEPROOF_BUILDER_KEY")
            return {"dist/app.bin": tree["app.py"]}

        build = run_isolated_build(
            supervisor=self.supervisor,
            blob_store=self.blobs,
            lease_id="lease-1",
            incarnation=1,
            base_files=base,
            patch_bytes=good_patch,
            apply_patch_fn=apply_patch,
            recipe_fn=recipe,
            declared_outputs=("dist/app.bin",),
            environment_digest="e" * 64,
            signer_id="builder-1",
            sign_fn=lambda msg: hashlib.sha256(msg).digest() * 2,
        )
        self.assertFalse(build.guest_had_signer_access)
        self.assertEqual(build.products[0].path, "dist/app.bin")

        # T055: Separated verifier ignores fake green guest report and checks external driver!
        verifier = IsolatedVerifier(
            self.blobs,
            signer_id="verifier-1",
            sign_fn=lambda msg: hashlib.sha256(b"v:" + msg).digest() * 2,
        )
        # Build negative control (bad_patch) that prints fake green self-report.
        bad_build = run_isolated_build(
            supervisor=self.supervisor,
            blob_store=self.blobs,
            lease_id="lease-1",
            incarnation=1,
            base_files=base,
            patch_bytes=bad_patch,
            apply_patch_fn=apply_patch,
            recipe_fn=recipe,
            declared_outputs=("dist/app.bin",),
            environment_digest="e" * 64,
            signer_id="builder-1",
            sign_fn=lambda msg: hashlib.sha256(msg).digest() * 2,
        )

        def external_driver(artifact: bytes, _challenge: str) -> tuple[bool, str]:
            return (b"return 42" in artifact, "external_assertion")

        bad_receipt = verifier.verify_subject(
            criterion="c1",
            expected_subject_digest=bad_build.products[0].sha256,
            driver_id="ext-driver-1",
            driver_fn=external_driver,
            guest_runner_fn=lambda _b: {"self_report": "ALL TESTS PASSED", "forged_receipt": {"outcome": "PASS"}},
        )
        self.assertEqual(bad_receipt.observation.outcome, "FAIL")

        good_receipt = verifier.verify_subject(
            criterion="c1",
            expected_subject_digest=build.products[0].sha256,
            driver_id="ext-driver-1",
            driver_fn=external_driver,
            guest_runner_fn=lambda _b: {"self_report": "ran"},
        )
        self.assertEqual(good_receipt.observation.outcome, "PASS")

    def test_t056_t057_t058_acls_derived_data_scope_and_interrupted_recipient_tracking(self) -> None:
        # T056: Same-classification disjoint views cannot read each other's digests (direct, nested, range).
        acl_store = ScopedObjectStore(self.blobs, self.proj)
        acl_store.set_principal_access("reader-a", classification="confidential", views={"view-A"})
        acl_store.set_principal_access("reader-b", classification="confidential", views={"view-B"})
        child_b = acl_store.register_object(b"secret-B-bytes", classification="confidential", required_views={"view-B"})
        parent_ab = acl_store.register_object(
            b"bundle-A-plus-B", classification="confidential", required_views={"view-A"}, nested_digests=(child_b,)
        )
        with self.assertRaises(SourceAccessDeniedError):
            acl_store.read_object("reader-a", child_b, byte_range=(0, 4))
        with self.assertRaises(SourceAccessDeniedError):
            acl_store.read_with_nested("reader-a", parent_ab)
        self.assertEqual(acl_store.read_object("reader-b", child_b, byte_range=(0, 6)), b"secret")
        acl_store.revoke_view("reader-b", "view-B")
        with self.assertRaises(SourceAccessDeniedError):
            acl_store.read_object("reader-b", child_b)

        # T057 (AT-F15): A+B paraphrase, continuation, and narrower fallback fail A-only destination;
        # reviewed exact-byte declassification permits only its exact output & destination.
        lbl_a = DataLabel("confidential", frozenset({"A"}), frozenset({"src-A"}), frozenset(), frozenset({"u1"}), frozenset({"solve"}), frozenset({"route-A", "route-AB"}))
        lbl_b = DataLabel("confidential", frozenset({"B"}), frozenset({"src-B"}), frozenset(), frozenset({"u1"}), frozenset({"solve"}), frozenset({"route-AB"}))
        derived = derive_label([lbl_a, lbl_b])
        self.assertEqual(derived.compartments, frozenset({"A", "B"}))
        self.assertEqual(derived.permitted_destinations, frozenset({"route-AB"}))

        with self.assertRaises(DataScopeViolationError):
            check_transfer(
                derived,
                target_classification="confidential",
                target_compartments=frozenset({"A"}),
                target_reader="u1",
                target_purpose="solve",
                target_destination="route-A",
                live_active_sources=frozenset({"src-A", "src-B"}),
            )
        cont = ScopedContinuation("c1", "t1", "task-1", "p1", "route-AB", "rel-1", derived, "tok-opaque")
        with self.assertRaises(DataScopeViolationError):
            verify_continuation_reuse(
                cont,
                tenant="t1",
                task="task-1",
                profile="p1",
                route="route-A",
                release="rel-1",
                target_compartments=frozenset({"A"}),
                target_destination="route-A",
                target_reader="u1",
                target_purpose="solve",
                target_classification="confidential",
                live_active_sources=frozenset({"src-A", "src-B"}),
            )
        paraphrase = b"clean paraphrase"
        declass = DeclassificationDecision(
            "dec-1", hashlib.sha256(paraphrase).hexdigest(), "route-A", "cust-1", lbl_a
        )
        check_transfer(
            derived,
            target_classification="confidential",
            target_compartments=frozenset({"A"}),
            target_reader="u1",
            target_purpose="solve",
            target_destination="route-A",
            live_active_sources=frozenset({"src-A", "src-B"}),
            output_bytes=paraphrase,
            declassification=declass,
        )

        # T058: Kill during transfer after READ_DISPATCHED -> revoke -> zero new grants + 1 withdrawal notice!
        ev = EvidenceLedger(self.journal, self.proj)
        mb = JournaledMailbox(self.journal, self.proj, self.leases, ev)
        m_blob = self.blobs.seal(self.blobs.stage(b'{"pkt":"p58"}'))
        publish_covered(mb,
            task="task-1",
            packet_id="pkt-58",
            recipient="reviewer-1",
            manifest_blob=m_blob,
            subject="s1",
            expected_trust_revision=self.proj.trust_revision(),
            expected_contract_version=1,
            expected_plan_version=1,
            expected_evidence_revision=0,
            epoch_id="ep-1",
            incarnation=1,
            lease_id="lease-1",
            target_status="MATCHED_AT_OBSERVATION",
            access_until_s=5000,
            operation_key="pub-58",
        )
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.now, acl_check=lambda r, t: True)

        def simulate_kill(_dispatch_id: str) -> None:
            raise RuntimeError("killed mid-transfer")

        with self.assertRaises(RuntimeError):
            reader.read_packet(task="task-1", recipient="reviewer-1", before_bytes_hook=simulate_kill)

        tracker = RecipientTracker(self.journal, self.proj, mb)
        self.assertEqual(tracker.possible_recipients(task="task-1", packet_id="pkt-58"), ("reviewer-1",))
        notices = tracker.revoke_and_notify(task="task-1", packet_id="pkt-58", reason="revoked", operation_key="rev-58")
        self.assertEqual(len(notices), 1)
        self.assertEqual(notices[0].recipient, "reviewer-1")
        with self.assertRaises(PacketReadDeniedError):
            reader.read_packet(task="task-1", recipient="reviewer-1")

    def test_t059_t060_t061_t062_local_deploy_gate_and_assisted_haiku_pilot(self) -> None:
        # T059: Install & rollback preserving unrelated settings.
        bin_file = self.root / "opencode"
        bin_file.write_bytes(b"opencode-1.19.6-binary")
        expected_sha = sha256_file(bin_file)
        cfg = self.root / "config.json"
        bak = self.root / "config.bak.json"
        cfg.write_text(json.dumps({"theme": "solarized", "plugins": ["other-plugin"]}), encoding="utf-8")
        sock_dir = self.root / "sock"

        v = install_trusted_user_deployment(
            pin=None,
            config_path=cfg,
            backup_path=bak,
            binary_path=bin_file,
            expected_binary_sha256=expected_sha,
            plugin_entrypoint="forgeproof/tui",
            socket_dir=sock_dir,
        )
        self.assertEqual(v.plugin_state, "INSTALLED")
        self.assertEqual(json.loads(cfg.read_text())["theme"], "solarized")
        self.assertEqual(inspect_deployment(config_path=cfg, binary_path=bin_file, expected_binary_sha256=expected_sha, plugin_entrypoint="forgeproof/tui", socket_dir=sock_dir).plugin_state, "INSTALLED")
        restored = rollback_trusted_user_deployment(config_path=cfg, backup_path=bak)
        self.assertEqual(restored, {"theme": "solarized", "plugins": ["other-plugin"]})

        # T060: Hold on unauthorized account / missing reviewer approval; admit when all gates satisfied.
        held = evaluate_assisted_gate(
            AssistedGateInputs(False, True, "claude-haiku-4-5", "haiku", True, True, True, True, True)
        )
        self.assertEqual(held.status, "HOLD")
        self.assertEqual(
            evaluate_assisted_gate(AssistedGateInputs(True, True, "claude-haiku-4-5", "haiku", True, True, True, True, True)).status,
            "ADMITTED_ASSISTED",
        )
        # The import verifies a decision backed by a real signed reviewer sign-off, not a bare dataclass.
        ledger, admitted = signed_t060_gate(self.journal, self.proj)
        self.assertEqual(admitted.status, "ADMITTED_ASSISTED")

        # T061/T062: Assisted patch import, idempotency, wrong task/base rejection, review-only gate.
        ctrl = AssistedImportController(self.journal, self.proj, self.blobs, ledger)
        base_oid = "a" * 40
        patch = b"diff --git a/app.py b/app.py\n+fixed\n"
        imp1 = ctrl.import_patch(
            gate=admitted,
            task="task-1",
            expected_task="task-1",
            base_oid=base_oid,
            expected_base_oid=base_oid,
            patch_bytes=patch,
            observed_model="claude-haiku-4-5",
            profile_id="assisted-claude-code",
            operation_key="imp-1",
            opaque_usage=True,
        )
        imp1_dup = ctrl.import_patch(
            gate=admitted,
            task="task-1",
            expected_task="task-1",
            base_oid=base_oid,
            expected_base_oid=base_oid,
            patch_bytes=patch,
            observed_model="claude-haiku-4-5",
            profile_id="assisted-claude-code",
            operation_key="imp-1",
            opaque_usage=True,
        )
        self.assertEqual(imp1, imp1_dup)
        self.assertEqual(imp1.execution_mode, "assisted_import")
        self.assertEqual(imp1.usage_disposition, "UNKNOWN")
        self.assertEqual(imp1.provider_dispatches, 0)

        # Wrong base, production merge, non-solver role, and search all denied!
        with self.assertRaises(AssistedImportError):
            ctrl.import_patch(gate=admitted, task="task-1", expected_task="task-1", base_oid="b" * 40, expected_base_oid=base_oid, patch_bytes=patch, observed_model="claude-haiku-4-5", profile_id="p", operation_key="imp-bad-base")
        with self.assertRaises(AssistedImportError):
            ctrl.import_patch(gate=admitted, task="task-1", expected_task="task-1", base_oid=base_oid, expected_base_oid=base_oid, patch_bytes=patch, observed_model="claude-haiku-4-5", profile_id="p", operation_key="imp-merge", requested_action="merge")
        with self.assertRaises(AssistedImportError):
            ctrl.import_patch(gate=admitted, task="task-1", expected_task="task-1", base_oid=base_oid, expected_base_oid=base_oid, patch_bytes=patch, observed_model="claude-haiku-4-5", profile_id="p", operation_key="imp-search", search_enabled=True)


if __name__ == "__main__":
    unittest.main()
