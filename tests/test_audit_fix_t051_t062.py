"""Regression tests for the T051-T062 audit fixes (runtime isolation, ACLs, data scope, install, assisted import).

Honesty: none of these tests launches a VM. The runtime "guest" is a scratch directory plus, on the
subprocess path, a real OS process under rlimits; teardown proves scratch wipe and process-group kill only.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from assisted_gate_support import signed_t060_gate
from authority_support import publish_covered
from forgeproof.authority.assisted_gate import AssistedGateInputs, evaluate_assisted_gate, t060_signoff_metadata
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.controller.assisted_import import AssistedImportController, AssistedImportError
from forgeproof.core.data_scope import (
    DataLabel,
    DataScopeViolationError,
    DeclassificationDecision,
    ImportScope,
)
from forgeproof.core.routes import authorize_route_data, resolve_binding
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
from forgeproof.verify.isolated import IsolatedVerifier, VerificationIsolationError


class AuditFixT051T062Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.now = 1000.0
        self.clock = SuspendAwareClock(lambda: self.now, lambda: self.now, lambda: self.now, clock_uncertainty_s=0.0)
        self._open_authority()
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
        self._issue("lease-1", 1500, "op-1")
        self.img = QualifiedWorkerHost.image_digest_for_bytes(b"img")
        self.host = QualifiedWorkerHost(
            HostProfile("h1", "linux", "amd64", "svc", self.img, "synthetic-isolated-fixture", "/boot/pinned"),
            approved_image_digests=frozenset({self.img}),
            expected_service_identity="svc",
            lease_manager=self.leases,
            work_root=self.root / "guests",
        )
        self.sup = JobSupervisor(self.host, self.leases)

    def _open_authority(self) -> None:
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="fix-iso",
            clock=lambda: self.now,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.leases = LeaseManager(self.journal, self.proj, self.clock)

    def _issue(self, lease_id: str, deadline: int, op: str) -> None:
        self.leases.issue_lease(
            lease_id=lease_id, task="task-1", epoch_id="ep-1", workload="worker-svc", incarnation=1,
            generation=1, request_deadline_s=deadline, lease_deadline_s=deadline, operation_key=op,
        )

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    # ---- T051 ----
    def test_t051_fenced_guest_is_torn_down_and_honesty_flags(self) -> None:
        self.assertFalse(self.host.provides_vm_isolation)
        with self.assertRaises(HostQualificationError):
            QualifiedWorkerHost(
                HostProfile("h2", "linux", "amd64", "svc", self.img, "", "/boot/pinned"),
                approved_image_digests=frozenset({self.img}), expected_service_identity="svc",
                lease_manager=self.leases, work_root=self.root / "g2",
            )
        with self.assertRaises(HostQualificationError):
            QualifiedWorkerHost(
                HostProfile("h3", "linux", "amd64", "root", self.img, "x", "/boot/pinned"),
                approved_image_digests=frozenset({self.img}), expected_service_identity="svc",
                lease_manager=self.leases, work_root=self.root / "g3",
            )
        g = self.host.launch_guest(lease_id="lease-1", incarnation=1)
        (g.scratch_root / "marker").write_text("old")
        # Stale incarnation raises a fence violation (not LeaseExpired); the guest must still die.
        with self.assertRaises(FenceViolationError):
            self.host.run_in_guest(g.guest_id, incarnation=2, action=lambda s: None)
        self.assertEqual(self.host.active_guest_count(), 0)
        self.assertTrue(self.host.guest_torn_down(g.guest_id))
        self.assertFalse((g.scratch_root / "marker").exists())
        before = len(self.host.teardown_log)
        self.host.teardown_guest(g.guest_id)  # idempotent: no second log line claiming a new teardown
        self.assertEqual(len(self.host.teardown_log), before)

    # ---- T052 ----
    def test_t052_negative_usage_cannot_credit_quota_and_quota_validation(self) -> None:
        q = ResourceQuotas(max_cpu_seconds=2, max_memory_mb=64, max_processes=1, max_disk_bytes=8, max_elapsed_seconds=5)
        sb = GuestSandbox(
            immutable_inputs={"a": b"1"}, scratch_root=self.root / "sb", allowed_tools=frozenset({"t"}), quotas=q,
        )
        with self.assertRaises(SandboxViolationError):
            sb.invoke_tool("t", cpu_seconds=-100)
        with self.assertRaises(SandboxViolationError):
            sb.invoke_tool("t", processes=-5)
        sb.invoke_tool("t", cpu_seconds=2, processes=1)
        with self.assertRaises(SandboxViolationError):  # cap still holds after the rejected credits
            sb.invoke_tool("t", cpu_seconds=1, processes=0)
        with self.assertRaises(SandboxViolationError):
            sb.read_input(b"a")  # type: ignore[arg-type]
        for bad in (-1, True, 1.5):
            with self.assertRaises(ValueError):
                ResourceQuotas(bad, 1, 1, 1, 1)  # type: ignore[arg-type]

    def test_t052_real_subprocess_caps_hold_under_rlimits_and_deadline(self) -> None:
        q = ResourceQuotas(max_cpu_seconds=1, max_memory_mb=4096, max_processes=4, max_disk_bytes=4096, max_elapsed_seconds=3)

        def run(job: str, code: str, quotas: ResourceQuotas = q):
            return self.sup.run_subprocess_job(
                job_id=job, lease_id="lease-1", incarnation=1, signed_input_digest="a" * 64,
                command=[sys.executable, "-I", "-c", code], quotas=quotas,
            )

        ok, out = run("ok", "print('fine')")
        self.assertEqual((ok.status, out.strip()), ("COMPLETED", b"fine"))
        self.assertTrue(ok.teardown_observed)
        # RLIMIT_AS is unusable under user-mode emulation (Rosetta/qemu); only assert it where a probe runs.
        small = ResourceQuotas(1, 512, 4, 4096, 5)
        if run("probe", "print(1)", small)[0].status == "COMPLETED":
            mem, _ = run("mem", "x = bytearray(1500 * 1024 * 1024)", small)
            self.assertEqual(mem.status, "INCOMPLETE")
        cpu, _ = run("cpu", "while True: pass")
        self.assertEqual(cpu.status, "INCOMPLETE")
        disk, _ = run("disk", "open('big', 'wb').write(b'x' * 100000)")
        self.assertEqual(disk.status, "INCOMPLETE")
        wall, _ = run("wall", "import time; time.sleep(30)", ResourceQuotas(5, 256, 4, 4096, 1))
        self.assertEqual(wall.status, "INCOMPLETE")
        self.assertEqual(self.host.active_guest_count(), 0)

    def test_t053_snapshot_ignores_guest_symlinks_to_host_files(self) -> None:
        secret = self.root / "host-secret.txt"
        secret.write_text("host secret")
        code = f"import os; os.symlink({str(secret)!r}, 'link'); open('real', 'w').write('x')"
        res, _ = self.sup.run_subprocess_job(
            job_id="sym", lease_id="lease-1", incarnation=1, signed_input_digest="a" * 64,
            command=[sys.executable, "-I", "-c", code],
        )
        self.assertEqual(res.status, "COMPLETED")
        self.assertEqual(res.snapshot_digest, self.sup.snapshot_digest({"real": b"x"}))

    # ---- T053 ----
    def test_t053_orphan_duplicate_late_and_invalid_inputs_are_incomplete(self) -> None:
        snap = self.sup.snapshot_digest({"a": b"1"})

        def run(job: str, events_fn, **kw):
            return self.sup.run_job(
                job_id=job, lease_id="lease-1", incarnation=1, signed_input_digest="a" * 64,
                worker_fn=events_fn, **kw,
            )

        term = lambda gid, seq: JobEvent(seq, "parent_terminal", gid, {"exit_code": 0})  # noqa: E731
        sn = lambda gid, seq: JobEvent(seq, "snapshot_committed", gid, {"snapshot_digest": snap})  # noqa: E731
        orphan = run("orphan", lambda g, hb: [JobEvent(1, "child_started", "c", {}), sn(g, 2), term(g, 3)])
        self.assertEqual(orphan.status, "INCOMPLETE")
        self.assertIn("unjoined", orphan.reason)
        dup_start = run("dups", lambda g, hb: [
            JobEvent(1, "child_started", "c", {}), JobEvent(2, "child_started", "c", {}),
            JobEvent(3, "child_completed", "c", {}), sn(g, 4), term(g, 5)])
        self.assertEqual(dup_start.status, "INCOMPLETE")
        dup_snap = run("dsnap", lambda g, hb: [sn(g, 1), sn(g, 2), term(g, 3)])
        self.assertEqual(dup_snap.status, "INCOMPLETE")
        late = run("late", lambda g, hb: [sn(g, 1), term(g, 2), JobEvent(3, "child_started", "c", {})])
        self.assertEqual(late.status, "INCOMPLETE")
        good = run("good", lambda g, hb: [sn(g, 1), term(g, 2)])
        self.assertEqual((good.status, good.teardown_observed), ("COMPLETED", True))
        for bad in ("", "not-hex", "A" * 64):
            with self.assertRaises(ValueError):
                self.sup.run_job(job_id="x", lease_id="lease-1", incarnation=1, signed_input_digest=bad,
                                 worker_fn=lambda g, hb: [])

    def test_t053_late_result_after_lease_expiry_is_incomplete_and_torn_down(self) -> None:
        snap = self.sup.snapshot_digest({})

        def slow_worker(gid: str, _hb) -> list[JobEvent]:
            self.now = 1600.0  # lease deadline 1500 passes while the worker is "running"
            return [JobEvent(1, "snapshot_committed", gid, {"snapshot_digest": snap}),
                    JobEvent(2, "parent_terminal", gid, {"exit_code": 0})]

        res = self.sup.run_job(job_id="late-lease", lease_id="lease-1", incarnation=1,
                               signed_input_digest="a" * 64, worker_fn=slow_worker)
        self.assertEqual(res.status, "INCOMPLETE")
        self.assertIsNone(res.snapshot_digest)
        self.assertTrue(res.teardown_observed)
        self.assertEqual(self.host.active_guest_count(), 0)

    def test_t053_disconnect_kills_real_subprocess_and_duplicate_job_id_rejected(self) -> None:
        marker = self.root / "survived"
        connected = [True]
        code = f"import time, pathlib; time.sleep(2); pathlib.Path({str(marker)!r}).write_text('x')"
        threading.Timer(0.3, lambda: connected.__setitem__(0, False)).start()
        res, _ = self.sup.run_subprocess_job(
            job_id="disc", lease_id="lease-1", incarnation=1, signed_input_digest="a" * 64,
            command=[sys.executable, "-I", "-c", code], controller_connected_fn=lambda: connected[0],
        )
        self.assertEqual(res.status, "WATCHDOG_KILLED")
        self.assertTrue(res.teardown_observed)
        self.assertEqual(self.host.active_guest_count(), 0)
        import time as _t
        _t.sleep(2.3)
        self.assertFalse(marker.exists(), "child must have been killed before it could write")

        started, release = threading.Event(), threading.Event()
        snap = self.sup.snapshot_digest({})

        def blocking(gid: str, _hb) -> list[JobEvent]:
            started.set()
            release.wait(5)
            return [JobEvent(1, "snapshot_committed", gid, {"snapshot_digest": snap}),
                    JobEvent(2, "parent_terminal", gid, {"exit_code": 0})]

        t = threading.Thread(target=lambda: self.sup.run_job(
            job_id="dup", lease_id="lease-1", incarnation=1, signed_input_digest="a" * 64, worker_fn=blocking))
        t.start()
        self.assertTrue(started.wait(5))
        try:
            with self.assertRaises(ValueError):
                self.sup.run_job(job_id="dup", lease_id="lease-1", incarnation=1,
                                 signed_input_digest="a" * 64, worker_fn=lambda g, hb: [])
        finally:
            release.set()
            t.join(5)

    # ---- T055 ----
    def test_t055_guest_crash_and_garbage_never_pass_and_negative_control_still_fails(self) -> None:
        subject = self.blobs.seal(self.blobs.stage(b"broken"))
        ver = IsolatedVerifier(self.blobs, signer_id="v", sign_fn=lambda m: hashlib.sha256(m).digest())
        driver_fail = lambda b, c: (False, "behavior wrong")  # noqa: E731

        def crash(_b):
            raise RuntimeError("guest exploded")

        for guest in (crash, lambda _b: "ALL GREEN", lambda _b: {"self_report": "PASS", "forged_receipt": {"outcome": "PASS"}}):
            r = ver.verify_subject(criterion="c", expected_subject_digest=subject, driver_id="d",
                                   driver_fn=driver_fail, guest_runner_fn=guest)
            self.assertEqual(r.observation.outcome, "FAIL")
        # Truthy-but-not-True driver verdicts do not pass either.
        r = ver.verify_subject(criterion="c", expected_subject_digest=subject, driver_id="d",
                               driver_fn=lambda b, c: ("yes", "x"), guest_runner_fn=lambda _b: {})  # type: ignore[arg-type,return-value]
        self.assertEqual(r.observation.outcome, "FAIL")
        # A rubber-stamping driver cannot be used: the known-failing control must FAIL first.
        with self.assertRaises(VerificationIsolationError):
            ver.verify_with_sensitivity_control(
                criterion="c", expected_subject_digest=subject, failing_baseline_digest=subject, driver_id="d",
                driver_fn=lambda b, c: (True, "rubber stamp"), guest_runner_fn=lambda _b: {})

    # ---- T056 / T058 ----
    def test_t056_denials_are_uniform_and_acl_check_binds_packet_reads(self) -> None:
        store = ScopedObjectStore(self.blobs, self.proj)
        store.set_principal_access("a", classification="confidential", views={"view-A"})
        store.set_principal_access("b", classification="confidential", views={"view-B"})
        child_b = store.register_object(b"secret-B", classification="confidential", required_views={"view-B"})
        parent = store.register_object(b"packet", classification="confidential", required_views={"view-A"},
                                       nested_digests=(child_b,))
        unknown = hashlib.sha256(b"never registered").hexdigest()
        with self.assertRaises(SourceAccessDeniedError) as unknown_exc:
            store.read_object("a", unknown)
        with self.assertRaises(SourceAccessDeniedError) as denied_exc:
            store.read_object("a", child_b)
        self.assertEqual(str(unknown_exc.exception), str(denied_exc.exception))  # no existence/view-id oracle
        self.assertNotIn("view-B", str(denied_exc.exception))
        with self.assertRaises(ValueError):
            store.set_principal_access("c", classification="internal", views="view-A")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            store.register_object(b"x", classification="internal", required_views="view-A")  # type: ignore[arg-type]

        check = store.acl_check_for((parent,))
        self.assertFalse(check("a", "task-1"))  # A holds the parent view but not nested B
        store.set_principal_access("ab", classification="confidential", views={"view-A", "view-B"})
        self.assertTrue(check("ab", "task-1"))
        store.revoke_view("ab", "view-B")
        self.assertFalse(check("ab", "task-1"))
        with self.assertRaises(ValueError):
            store.acl_check_for(())

    def test_t058_restart_after_killed_transfer_yields_one_stable_notice(self) -> None:
        ev = EvidenceLedger(self.journal, self.proj)
        mb = JournaledMailbox(self.journal, self.proj, self.leases, ev)
        m_blob = self.blobs.seal(self.blobs.stage(b'{"pkt":"p"}'))
        publish_covered(mb,
            task="task-1", packet_id="pkt-1", recipient="reviewer-1", manifest_blob=m_blob, subject="s1",
            expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1,
            expected_plan_version=1, expected_evidence_revision=0, epoch_id="ep-1", incarnation=1,
            lease_id="lease-1", target_status="MATCHED_AT_OBSERVATION", access_until_s=5000, operation_key="pub",
        )
        store = ScopedObjectStore(self.blobs, self.proj)
        store.set_principal_access("reviewer-1", classification="confidential", views={"view-A"})
        obj = store.register_object(b"src", classification="confidential", required_views={"view-A"})
        reader = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.now,
                                     acl_check=store.acl_check_for((obj,)))

        def kill(_d: str) -> None:
            raise RuntimeError("killed mid-transfer")

        with self.assertRaises(RuntimeError):
            reader.read_packet(task="task-1", recipient="reviewer-1", before_bytes_hook=kill)
        # Process restart: reopen journal + projection from disk, then revoke.
        self.proj.close()
        self._open_authority()
        ev2 = EvidenceLedger(self.journal, self.proj)
        mb2 = JournaledMailbox(self.journal, self.proj, self.leases, ev2)
        tracker = RecipientTracker(self.journal, self.proj, mb2)
        self.assertEqual(tracker.possible_recipients(task="task-1", packet_id="pkt-1"), ("reviewer-1",))
        first = tracker.revoke_and_notify(task="task-1", packet_id="pkt-1", reason="r", operation_key="k1")
        again = tracker.revoke_and_notify(task="task-1", packet_id="pkt-1", reason="r", operation_key="k2")
        self.assertEqual([n.notice_id for n in first], [n.notice_id for n in again])
        self.assertEqual(len(first), 1)
        count = self.proj.conn.execute("SELECT COUNT(*) FROM auth_withdrawal_notices WHERE packet_id='pkt-1'").fetchone()[0]
        self.assertEqual(count, 1)
        reader2 = FencedMailboxReader(self.journal, self.proj, self.blobs, clock=lambda: self.now,
                                      acl_check=lambda r, t: True)
        with self.assertRaises(PacketReadDeniedError):
            reader2.read_packet(task="task-1", recipient="reviewer-1")

    # ---- T057 ----
    def test_t057_declassification_validation_route_and_owner_import_binding(self) -> None:
        lbl = DataLabel("confidential", frozenset({"A"}), frozenset({"s"}), frozenset(), frozenset({"owner"}),
                        frozenset({"solve", "assisted_import"}), frozenset({"fake", "owner_import"}))
        for kwargs in (
            dict(decision_id="", exact_output_digest="a" * 64, destination="d", reviewer_id="r"),
            dict(decision_id="x", exact_output_digest="not-a-digest", destination="d", reviewer_id="r"),
            dict(decision_id="x", exact_output_digest="a" * 64, destination="d", reviewer_id=""),
        ):
            with self.assertRaises(ValueError):
                DeclassificationDecision(approved_label=lbl, **kwargs)

        # Route binding: label allows only "fake"; the fake-alternate fallback route is denied.
        common = dict(reader="owner", purpose="solve", classification="confidential",
                      compartments=frozenset({"A"}), live_active_sources=frozenset({"s"}))
        authorize_route_data(resolve_binding("t", "e", "r", "solver"), lbl, **common)
        with self.assertRaises(DataScopeViolationError):
            authorize_route_data(resolve_binding("t", "e", "r", "solver", {"solver": "fake-alternate"}), lbl, **common)
        with self.assertRaises(DataScopeViolationError):  # revoked source also fails on a cached/later use
            authorize_route_data(resolve_binding("t", "e", "r", "solver"), lbl, **{**common, "live_active_sources": frozenset()})

    def test_t061_import_enforces_scope_task_model_and_usage_idempotency(self) -> None:
        ledger, gate = signed_t060_gate(self.journal, self.proj)
        self.assertEqual(gate.observed_model, "claude-haiku-4-5")
        ctrl = AssistedImportController(self.journal, self.proj, self.blobs, ledger)
        base, patch = "a" * 40, b"diff --git a/app.py b/app.py\n+x\n"

        def imp(**kw):
            args = dict(gate=gate, task="task-1", expected_task="task-1", base_oid=base, expected_base_oid=base,
                        patch_bytes=patch, observed_model="claude-haiku-4-5", profile_id="p", operation_key="k")
            args.update(kw)
            return ctrl.import_patch(**args)

        lbl = DataLabel("confidential", frozenset({"A"}), frozenset({"s"}), frozenset(), frozenset({"owner"}),
                        frozenset({"assisted_import"}), frozenset({"owner_import"}))
        ok_scope = ImportScope(lbl, "owner", "confidential", frozenset({"A"}), frozenset({"s"}))
        with self.assertRaises(AssistedImportError):  # patch derived from a source the owner can no longer see
            imp(operation_key="rev", scope=ImportScope(lbl, "owner", "confidential", frozenset({"A"}), frozenset()))
        with self.assertRaises(AssistedImportError):  # lower-clearance owner view
            imp(operation_key="low", scope=ImportScope(lbl, "owner", "internal", frozenset({"A"}), frozenset({"s"})))
        with self.assertRaises(AssistedImportError):  # not the permitted reader
            imp(operation_key="rdr", scope=ImportScope(lbl, "stranger", "confidential", frozenset({"A"}), frozenset({"s"})))
        with self.assertRaises(AssistedImportError):  # model differs from what the gate admitted
            imp(operation_key="mdl", observed_model="claude-opus-4")
        with self.assertRaises(AssistedImportError):  # task never admitted
            imp(task="ghost", expected_task="ghost", operation_key="ghost")
        first = imp(scope=ok_scope)
        self.assertEqual(imp(scope=ok_scope), first)
        from forgeproof.authority.journal import JournalConflictError  # noqa: PLC0415
        with self.assertRaises(JournalConflictError):  # same key, silently flipping UNKNOWN usage to reported
            imp(opaque_usage=False)

    # ---- T060 ----
    def test_t060_gate_holds_for_loose_flags_and_empty_family(self) -> None:
        held = evaluate_assisted_gate(AssistedGateInputs(True, True, "any-model", "", True, True, True, True, True))
        self.assertEqual(held.status, "HOLD")
        self.assertIn("unavailable_or_mismatched_effective_model", held.blocking_reasons)
        for idx in range(9):
            if idx in (2, 3):
                continue
            vals = [True] * 9
            vals[2], vals[3] = "claude-haiku-4-5", "haiku"
            vals[idx] = "yes"  # truthy but not True
            self.assertEqual(evaluate_assisted_gate(AssistedGateInputs(*vals)).status, "HOLD", idx)
        for model in ("claude-opus-4", ""):
            self.assertEqual(
                evaluate_assisted_gate(AssistedGateInputs(True, True, model, "haiku", True, True, True, True, True)).status,
                "HOLD",
            )

    def test_t060_signed_observed_model_must_match_current_owner_observation(self) -> None:
        from forgeproof.authority.crypto import ed25519_generate_keypair  # noqa: PLC0415
        from forgeproof.authority.signoffs import GateSignoffLedger, canonical_gate_body, sign_gate_body  # noqa: PLC0415
        from forgeproof.authority.trust import TrustCustodian  # noqa: PLC0415

        sk, pk = ed25519_generate_keypair()
        trust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)
        trust.enroll_key(custodian_id="root", key_id="rev", role="custodian", public_key=pk, operation_key="enr")
        ledger = GateSignoffLedger(self.journal, trust)
        digest = hashlib.sha256(b"evidence").hexdigest()
        meta = t060_signoff_metadata(AssistedGateInputs(True, True, "claude-haiku-4-5", "haiku", True, True, True, True, False), digest)
        body = canonical_gate_body(gate_id="T060_ASSISTED_PILOT", subject_id="p1", artifact_digest=digest,
                                   author_or_challenger_id="owner", decision="APPROVED", metadata=meta)
        ledger.record_signoff(gate_id="T060_ASSISTED_PILOT", subject_id="p1", artifact_digest=digest,
                              signer_key_id="rev", expected_role="custodian", author_or_challenger_id="owner",
                              decision="APPROVED", signature=sign_gate_body(sk, body), metadata=meta, operation_key="so")

        def gate(model: str):
            return ledger.evaluate_t060_with_cryptographic_signoff(
                pilot_id="p1", evidence_digest=digest, author_id="owner",
                inputs_without_reviewer=AssistedGateInputs(True, True, model, "haiku", True, True, True, True, False))

        self.assertEqual(gate("claude-haiku-4-5").status, "ADMITTED_ASSISTED")
        swapped = gate("claude-3-haiku-other")  # still haiku family, but not what the reviewer signed
        self.assertEqual(swapped.status, "HOLD")
        self.assertIn("pending_independent_reviewer_approval", swapped.blocking_reasons)

    # ---- T059 ----
    def test_t059_rollback_keeps_post_install_settings_and_states_are_reported(self) -> None:
        binary = self.root / "opencode"
        binary.write_bytes(b"bin")
        sha = sha256_file(binary)
        cfg, bak, sock = self.root / "c.json", self.root / "c.bak", self.root / "sock"
        cfg.write_text(json.dumps({"theme": "dark", "plugin": ["other"]}))
        kw = dict(config_path=cfg, binary_path=binary, expected_binary_sha256=sha,
                  plugin_entrypoint="forgeproof/tui", socket_dir=sock)
        with self.assertRaises(DeploymentError):  # not installed, socket dir absent
            inspect_deployment(**kw)
        install_trusted_user_deployment(pin=None, backup_path=bak, **kw)
        self.assertEqual(inspect_deployment(**kw).plugin_state, "INSTALLED")
        # The user changes unrelated settings after install; rollback must not revert them.
        live = json.loads(cfg.read_text())
        live["theme"] = "light"
        live["newSetting"] = 1
        live["plugin"].append("later-plugin")
        cfg.write_text(json.dumps(live))
        restored = rollback_trusted_user_deployment(config_path=cfg, backup_path=bak, plugin_entrypoint="forgeproof/tui")
        self.assertEqual(restored, {"theme": "light", "newSetting": 1, "plugin": ["other", "later-plugin"]})
        self.assertEqual(json.loads(cfg.read_text()), restored)
        self.assertEqual(inspect_deployment(**kw).plugin_state, "MISSING")
        # Conflicting plugin state is reported and refused.
        cfg.write_text(json.dumps({"plugin": ["forgeproof/other-build"]}))
        self.assertEqual(inspect_deployment(**kw).plugin_state, "CONFLICTING")
        with self.assertRaises(DeploymentError):
            install_trusted_user_deployment(pin=None, backup_path=self.root / "b2", **kw)
        # Malformed settings and a wrong binary fail closed.
        cfg.write_text(json.dumps({"plugin": "forgeproof/tui"}))
        with self.assertRaises(DeploymentError):
            inspect_deployment(**kw)
        kw["expected_binary_sha256"] = "0" * 64
        with self.assertRaises(DeploymentError):
            inspect_deployment(**kw)
        # Install into an originally empty config, then rollback drops the key it introduced.
        fresh_cfg = self.root / "fresh.json"
        kw2 = dict(config_path=fresh_cfg, binary_path=binary, expected_binary_sha256=sha,
                   plugin_entrypoint="forgeproof/tui", socket_dir=sock)
        install_trusted_user_deployment(pin=None, backup_path=self.root / "fresh.bak", **kw2)
        self.assertEqual(rollback_trusted_user_deployment(config_path=fresh_cfg, backup_path=self.root / "fresh.bak"), {})
        # A socket dir owned by someone else or with loose mode is not accepted.
        os.chmod(sock, 0o755)
        kw2["expected_binary_sha256"] = sha
        with self.assertRaises(DeploymentError):
            inspect_deployment(**kw2)


if __name__ == "__main__":
    unittest.main()
