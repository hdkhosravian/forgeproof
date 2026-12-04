"""Second-pass audit regressions: assisted gate binding, pilot evidence, gateway fences, runtime enforcement, CLI evidence.

Honesty: nothing here talks to a real provider or starts a VM. The runtime guest is a scratch directory; RLIMIT_NPROC
is only observable as a set limit when running as root (kernel enforcement needs a non-root uid).
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest import mock

from assisted_gate_support import signed_t060_gate
from test_audit_fix_t063_t073 import GatewayFixture, _profile

from forgeproof.authority.assisted_gate import AssistedGateDecision, AssistedGateInputs, t060_signoff_metadata
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign, ed25519_verify
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.signoffs import GateSignoffLedger, canonical_gate_body, sign_gate_body
from forgeproof.authority.trust import TrustCustodian
from forgeproof.controller.assisted_import import AssistedImportController, AssistedImportError
from forgeproof.evaluation.paired import PairedArmObservation, evaluate_paired_arms
from forgeproof.gateway.dispatch import GatewayClaimBoundary
from forgeproof.gateway.http_adapters import _resolve_broker_secret
from forgeproof.gateway.portability import ContextShortfallError, MultiRouteResolver
from forgeproof.gateway.context import PreflightResult
from forgeproof.gateway.profiles import ProfileBroker, QualificationReport, RouteAuthorizationError, qualify_managed_solver
from forgeproof.gateway.resilience import ResilientGatewayRunner
from forgeproof.gateway.settlement import SettlementManager
from forgeproof.ops import runners
from forgeproof.ops.runners import AssistedPilotHeldError, run_assisted_pilot_e2e
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.sandbox import (
    EXECUTABLE_APPROVAL_PREFIX,
    GuestSandbox,
    ResourceQuotas,
    SandboxViolationError,
)
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore

_EVENTS = [
    JobEvent(1, "snapshot_committed", "parent", {"snapshot_digest": "a" * 64}),
    JobEvent(2, "parent_terminal", "parent", {"exit_code": 0}),
]


class AssistedGateBindingTests(GatewayFixture):
    """Gap 2: the gate decision is only a claim; import re-derives it from the signed reviewer sign-off."""

    def _import(self, ctrl, gate, key="k"):
        return ctrl.import_patch(
            gate=gate, task="task-1", expected_task="task-1", base_oid="a" * 40, expected_base_oid="a" * 40,
            patch_bytes=b"diff --git a/a.py b/a.py\n+x\n", observed_model="claude-haiku-4-5", profile_id="p", operation_key=key,
        )

    def test_forged_unsigned_decision_and_missing_ledger_are_refused(self) -> None:
        ledger, gate = signed_t060_gate(self.journal, self.proj)
        forged = AssistedGateDecision("ADMITTED_ASSISTED", (), False, "claude-haiku-4-5")
        with self.assertRaises(AssistedImportError):
            self._import(AssistedImportController(self.journal, self.proj, self.blobs_store(), ledger), forged)
        with self.assertRaises(AssistedImportError):  # a genuine decision is useless without a ledger to verify it
            self._import(AssistedImportController(self.journal, self.proj, self.blobs_store()), gate)
        self.assertEqual(self._import(AssistedImportController(self.journal, self.proj, self.blobs_store(), ledger), gate).execution_mode, "assisted_import")

    def test_decision_fields_cannot_be_swapped_after_signing(self) -> None:
        ledger, gate = signed_t060_gate(self.journal, self.proj)
        ctrl = AssistedImportController(self.journal, self.proj, self.blobs_store(), ledger)
        for n, bad in enumerate((
            replace(gate, inputs_digest="0" * 64),
            replace(gate, evidence_digest="1" * 64),
            replace(gate, pilot_id="other-pilot"),
            replace(gate, author_id="someone-else"),
            replace(gate, observed_model="claude-haiku-9"),
        )):
            with self.assertRaises(AssistedImportError, msg=str(bad)):
                self._import(ctrl, bad, key=f"k-{n}")

    def test_signed_inputs_with_a_failed_input_cannot_be_forced_to_admit(self) -> None:
        # The reviewer signed inputs where isolation evidence was False; flipping the decision to admitted must fail.
        ledger, held = signed_t060_gate(self.journal, self.proj, flags=(True, True, False, True, True))
        self.assertEqual(held.status, "HOLD")
        forged = replace(held, status="ADMITTED_ASSISTED", blocking_reasons=(), observed_model="claude-haiku-4-5")
        with self.assertRaises(AssistedImportError):
            self._import(AssistedImportController(self.journal, self.proj, self.blobs_store(), ledger), forged)

    def test_signoff_without_input_binding_does_not_admit(self) -> None:
        sk, pk = ed25519_generate_keypair()
        trust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)
        trust.enroll_key(custodian_id="root", key_id="rev", role="custodian", public_key=pk, operation_key="enr")
        ledger = GateSignoffLedger(self.journal, trust)
        digest = hashlib.sha256(b"ev").hexdigest()
        meta = {"observed_model": "claude-haiku-4-5"}  # the pre-fix shape: model only, inputs unbound
        body = canonical_gate_body(gate_id="T060_ASSISTED_PILOT", subject_id="p1", artifact_digest=digest,
                                   author_or_challenger_id="owner", decision="APPROVED", metadata=meta)
        ledger.record_signoff(gate_id="T060_ASSISTED_PILOT", subject_id="p1", artifact_digest=digest, signer_key_id="rev",
                              expected_role="custodian", author_or_challenger_id="owner", decision="APPROVED",
                              signature=sign_gate_body(sk, body), metadata=meta, operation_key="so")
        inputs = AssistedGateInputs(True, True, "claude-haiku-4-5", "haiku", True, True, True, True, False)
        gate = ledger.evaluate_t060_with_cryptographic_signoff(
            pilot_id="p1", inputs_without_reviewer=inputs, evidence_digest=digest, author_id="owner")
        self.assertEqual(gate.status, "HOLD")
        # Signed over different gate inputs (isolation False) than the owner now presents: also HOLD.
        other = replace(inputs, isolation_evidence_passed=False)
        meta2 = t060_signoff_metadata(other, digest)
        ledger.record_signoff(gate_id="T060_ASSISTED_PILOT", subject_id="p2", artifact_digest=digest, signer_key_id="rev",
                              expected_role="custodian", author_or_challenger_id="owner", decision="APPROVED",
                              signature=sign_gate_body(sk, canonical_gate_body(
                                  gate_id="T060_ASSISTED_PILOT", subject_id="p2", artifact_digest=digest,
                                  author_or_challenger_id="owner", decision="APPROVED", metadata=meta2)),
                              metadata=meta2, operation_key="so2")
        self.assertEqual(ledger.evaluate_t060_with_cryptographic_signoff(
            pilot_id="p2", inputs_without_reviewer=inputs, evidence_digest=digest, author_id="owner").status, "HOLD")

    def blobs_store(self) -> BlobStore:
        return BlobStore(self.root / "blobs")


class PilotEvidenceTests(unittest.TestCase):
    """Gap 1: T060 gate inputs come from observed probes; missing or failing evidence holds the pilot."""

    def _run(self, tmp: str, **kw):
        rev_sk, rev_pk = ed25519_generate_keypair()
        return run_assisted_pilot_e2e(
            work_dir=Path(tmp) / "pilot", owner_key_id="owner-alice", reviewer_key_id="reviewer-bob",
            reviewer_private_key=rev_sk, reviewer_public_key=rev_pk, builder_private_key=ed25519_generate_keypair()[0],
            verifier_private_key=ed25519_generate_keypair()[0], **kw)

    def test_default_pilot_holds_without_owner_attestation_and_observed_deployment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AssistedPilotHeldError) as ctx:
                self._run(tmp)
        reasons = set(ctx.exception.reasons)
        self.assertLessEqual({"unauthorized_owner_account", "unapproved_data_view", "unqualified_local_deployment"}, reasons)
        # Probes that really ran and passed are not in the hold reasons: the inputs are derived, not hardcoded.
        self.assertFalse(reasons & {"unqualified_isolation_boundary", "unqualified_recovery_drill", "unqualified_trust_custody"})

    def test_failed_isolation_probe_or_recovery_drill_holds(self) -> None:
        from test_gates_http_pty_and_ed25519 import _install_fixture_deployment  # noqa: PLC0415

        for target, bad_value, reason in (
            ("_probe_isolation", {"network_denied": False}, "unqualified_isolation_boundary"),
        ):
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runners, target, return_value=bad_value):
                with self.assertRaises(AssistedPilotHeldError) as ctx:
                    self._run(tmp, owner_account_authorized=True, owner_approved_data_view=True,
                              deployment=_install_fixture_deployment(Path(tmp)))
                self.assertIn(reason, ctx.exception.reasons)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runners, "run_recovery_drill", side_effect=RuntimeError("boom")):
            with self.assertRaises(AssistedPilotHeldError) as ctx:
                self._run(tmp, owner_account_authorized=True, owner_approved_data_view=True,
                          deployment=_install_fixture_deployment(Path(tmp)))
            self.assertEqual(ctx.exception.reasons, ("unqualified_recovery_drill",))


class ResilienceEmptyPayloadTests(unittest.TestCase):
    """Gap 3: HTTP 200 without a usable payload is not APPLIED."""

    def test_empty_200_is_held_and_only_retried_with_destination_idempotency(self) -> None:
        for payload in (None, "", "  ", {}, []):
            calls: list[int] = []
            runner = ResilientGatewayRunner(clock_ms=lambda: 0, max_attempts=3)

            def call(a: int, payload=payload) -> dict:
                calls.append(a)
                return {"http_status": 200, "payload": payload, "usage": {"input_tokens": 1, "output_tokens": 1}}

            out = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call)
            self.assertEqual((out.status, calls), ("UNKNOWN_HELD", [1]), repr(payload))
            self.assertIsNone(out.result)
            calls.clear()
            idem = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call, destination_idempotent=True)
            self.assertEqual((idem.status, idem.total_submissions), ("UNKNOWN_HELD", 3), repr(payload))
        missing = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=lambda a: {"http_status": 200})
        self.assertEqual(missing.status, "UNKNOWN_HELD")
        ok = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=lambda a: {"http_status": 200, "payload": {"k": 1}})
        self.assertEqual((ok.status, ok.result), ("APPLIED", {"k": 1}))


class SettlementFenceTests(GatewayFixture):
    """Gap 4: releasing capacity (ABSENT) needs the live incarnation fence."""

    def _claimed(self, key: str) -> None:
        self.prepare(key)
        GatewayClaimBoundary(self.journal, self.proj, self.leases).claim_once(effect_key=key, incarnation=1, lease_id="l1")

    def test_absent_without_live_fence_is_refused_and_writes_nothing(self) -> None:
        self._claimed("e1")
        sm = SettlementManager(self.journal, self.proj)
        before = self.journal.verify_continuity().sequence
        for live in (None, True, "1"):
            with self.assertRaises(FenceViolationError):
                sm.settle(effect_key="e1", task="task-1", settlement="ABSENT", live_incarnation=live)  # type: ignore[arg-type]
        self.assertEqual(self.journal.verify_continuity().sequence, before)
        self.assertEqual(self.res.remaining_capacity("calls"), 2)
        rec = sm.settle(effect_key="e1", task="task-1", settlement="ABSENT", live_incarnation=1)
        self.assertTrue(rec.capacity_released)
        self.assertEqual(self.res.remaining_capacity("calls"), 3)

    def test_stale_live_fence_cannot_release_capacity_and_lookup_absent_needs_fence(self) -> None:
        self._claimed("e1")
        self._claimed("e2")
        sm = SettlementManager(self.journal, self.proj)
        self.journal.mint_incarnation("inc-2", reason="takeover")
        self.proj.replay()
        with self.assertRaises(FenceViolationError):
            sm.settle(effect_key="e1", task="task-1", settlement="ABSENT", live_incarnation=1)
        # A provider lookup that says ABSENT without a live fence only holds the effect.
        held = sm.reconcile_lost_ack(effect_key="e2", task="task-1", supports_lookup=True, lookup_fn=lambda _k: ("ABSENT", ""))
        self.assertEqual((held.settlement, held.capacity_released, held.retry_permitted), ("UNKNOWN_EFFECT", False, False))
        self.assertEqual(self.res.remaining_capacity("calls"), 1)


class PreflightBindingTests(unittest.TestCase):
    """Gap 5: a caller-supplied FIT preflight cannot excuse an oversized payload."""

    def test_forged_fit_preflight_does_not_bypass_payload_measurement(self) -> None:
        broker = ProfileBroker(allowlisted_profiles={"small"}, clock=lambda: 1.0)
        broker.register_profile(_profile("small", auth_ref="ks", context_limit_tokens=400, model="ms"), broker_credential_ref="v:s")
        r = MultiRouteResolver(broker)
        seen: list[int] = []
        r.register_adapter("ad", lambda p, pay: seen.append(1) or {"effective_model": p.observed_effective_model})
        r.bind_profile_adapter("small", "ad")
        s = r.open_session(profile_id="small", role="solver", task="t", required_compartments=frozenset({"A"}), requested_operation="text")
        forged = PreflightResult("FIT", 10, 400, 0, (), (), (), (), {"tiny": True})
        kw = dict(session=s, role="solver", required_compartments=frozenset({"A"}), requested_operation="text")
        with self.assertRaises(ContextShortfallError):
            r.invoke(payload={"p": "x" * 5000}, context_preflight=forged, **kw)
        self.assertEqual(seen, [])
        r.invoke(payload={"p": "ok"}, context_preflight=forged, **kw)  # a payload that really fits still goes through
        self.assertEqual(seen, [1])


class EnvCredentialAllowlistTests(unittest.TestCase):
    """Gap 6: `env:` references only read FORGEPROOF_* or operator-declared variables."""

    def test_arbitrary_env_var_is_not_readable(self) -> None:
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "topsecret", "FORGEPROOF_KEY_A": "good-key", "MY_KEY": "declared"}):
            with self.assertRaises(RouteAuthorizationError):
                _resolve_broker_secret(_profile(auth_ref="env:AWS_SECRET_ACCESS_KEY"), None)
            self.assertEqual(_resolve_broker_secret(_profile(auth_ref="env:FORGEPROOF_KEY_A"), None), "good-key")
            with self.assertRaises(RouteAuthorizationError):
                _resolve_broker_secret(_profile(auth_ref="env:MY_KEY"), None)
            self.assertEqual(_resolve_broker_secret(_profile(auth_ref="env:MY_KEY"), None, frozenset({"MY_KEY"})), "declared")


class QualifyHttpCliTests(unittest.TestCase):
    """Gap 7: qualify-http binds its profile to a real expiry and the probe transcript digest."""

    @staticmethod
    def _cli():
        spec = importlib.util.spec_from_file_location("forgeproof_ops_cli", Path(__file__).resolve().parents[1] / "scripts" / "forgeproof_ops.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["forgeproof_ops_cli"] = mod
        spec.loader.exec_module(mod)
        return mod

    ARGS = ["qualify-http", "--protocol", "anthropic", "--profile-id", "p", "--endpoint", "http://127.0.0.1:1/v1",
            "--api-key-env", "FORGEPROOF_X", "--requested-model", "m", "--expected-effective-model", "m-exact"]

    def test_digest_binds_the_probe_transcript(self) -> None:
        profile = _profile()
        probe = lambda quota: (lambda kind: {"benign_tool": {"tool_echo_ok": True, "effective_model": "m-exact", "terminal_marker": "complete", "quotas": {"x-ratelimit-limit": quota}},
                                             "cancel": {"canceled": True}, "settlement": {"settlement": "UNKNOWN_EFFECT"}}[kind])
        a = qualify_managed_solver(profile=profile, probe_fn=probe("9"))
        b = qualify_managed_solver(profile=profile, probe_fn=probe("10"))
        self.assertTrue(a.qualified and b.qualified)
        self.assertNotEqual(a.evidence_digest, b.evidence_digest)

    def test_requires_expiry_and_uses_real_digests(self) -> None:
        cli = self._cli()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(self.ARGS)  # --alias-expires-at-s is mandatory
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(cli.main(self.ARGS + ["--alias-expires-at-s", "1"]), 1)  # already in the past
        seen: dict = {}

        def fake_qualify(*, profile, adapter):
            seen["profile"], seen["adapter"] = profile, adapter
            return QualificationReport("p", "solver", "m-exact", True, True, True, True, (), "d" * 64, True)

        out = io.StringIO()
        future = int(time.time()) + 3600
        with mock.patch.object(cli, "qualify_live_http_profile", fake_qualify), redirect_stdout(out):
            self.assertEqual(cli.main(self.ARGS + ["--alias-expires-at-s", str(future)]), 0)
        prof = seen["profile"]
        self.assertEqual(prof.alias_expires_at_s, future)
        self.assertNotEqual(prof.evidence_digest, "0" * 64)
        self.assertEqual(seen["adapter"].env_allowlist, frozenset({"FORGEPROOF_X"}))
        self.assertEqual(json.loads(out.getvalue())["evidence_digest"], "d" * 64)


class RuntimeFixture(GatewayFixture):
    def setUp(self) -> None:
        super().setUp()
        img = QualifiedWorkerHost.image_digest_for_bytes(b"img")
        self.host = QualifiedWorkerHost(
            HostProfile("h1", "linux", "amd64", "svc", img, "synthetic-isolated-fixture", "/boot/pinned"),
            approved_image_digests=frozenset({img}), expected_service_identity="svc",
            lease_manager=self.leases, work_root=self.root / "guests",
        )
        self.sup = JobSupervisor(self.host, self.leases)
        self.release = threading.Event()
        self.addCleanup(self.release.set)  # frees abandoned in-process worker threads

    def job(self, name, worker, **kw):
        return dict(job_id=name, lease_id="l1", incarnation=1, signed_input_digest="b" * 64, worker_fn=worker, **kw)


class StartupTimeoutTests(RuntimeFixture):
    """Gap 8 (AT-O1): a stalled startup is recorded as such, the guest is killed, and retries are bounded."""

    def _hang(self, _guest, _hb):
        self.release.wait(10)
        return []

    def test_stalled_startup_is_a_startup_timeout_not_a_model_failure(self) -> None:
        res = self.sup.run_job(**self.job("j1", self._hang), startup_timeout_s=0.1)
        self.assertEqual(res.status, "STARTUP_TIMEOUT")
        self.assertIn("did not start", res.reason)
        self.assertTrue(res.teardown_observed)
        self.assertEqual(self.host.active_guest_count(), 0)
        ok = self.sup.run_job(**self.job("j2", lambda _g, hb: (hb(), list(_EVENTS))[1]), startup_timeout_s=0.5)
        self.assertEqual(ok.status, "COMPLETED")

    def test_backoff_is_bounded_exponential_and_retries_only_startup_stalls(self) -> None:
        sleeps: list[float] = []
        res, statuses = self.sup.run_job_with_startup_backoff(
            startup_timeout_s=0.05, max_startup_attempts=3, base_backoff_s=0.5, sleep_fn=sleeps.append, **self.job("j3", self._hang))
        self.assertEqual((res.status, statuses), ("STARTUP_TIMEOUT", ("STARTUP_TIMEOUT",) * 3))
        self.assertEqual(sleeps, [0.5, 1.0])
        self.assertIn("giving up", res.reason)
        self.assertEqual(self.host.active_guest_count(), 0)
        attempts: list[int] = []

        def flaky(_g, hb):
            attempts.append(1)
            if len(attempts) == 1:
                self.release.wait(10)
                return []
            hb()
            return list(_EVENTS)

        res2, st2 = self.sup.run_job_with_startup_backoff(startup_timeout_s=0.1, sleep_fn=lambda _s: None, **self.job("j4", flaky))
        self.assertEqual((res2.status, st2), ("COMPLETED", ("STARTUP_TIMEOUT", "COMPLETED")))
        # A started job that ends INCOMPLETE is a real failure and is never retried as a stall.
        bad = [JobEvent(1, "child_started", "c1", {})]
        res3, st3 = self.sup.run_job_with_startup_backoff(
            startup_timeout_s=0.1, sleep_fn=lambda _s: None, **self.job("j5", lambda _g, hb: (hb(), bad)[1]))
        self.assertEqual((res3.status, st3), ("INCOMPLETE", ("INCOMPLETE",)))
        with self.assertRaises(ValueError):
            self.sup.run_job_with_startup_backoff(startup_timeout_s=0.1, max_startup_attempts=0, **self.job("j6", self._hang))


class ProcessCapTests(RuntimeFixture):
    """Gap 9: RLIMIT_NPROC is set from the quota on the subprocess path (enforced by the kernel for non-root uids)."""

    def _run(self, name, code, procs):
        q = ResourceQuotas(max_cpu_seconds=5, max_memory_mb=512, max_processes=procs, max_disk_bytes=4096, max_elapsed_seconds=10)
        res, out = self.sup.run_subprocess_job(
            job_id=name, lease_id="l1", incarnation=1, signed_input_digest="c" * 64, command=[sys.executable, "-I", "-c", code], quotas=q)
        return res, out.decode()

    def test_nproc_limit_is_applied_to_the_guest_process(self) -> None:
        res, out = self._run("np1", "import resource;print(resource.getrlimit(resource.RLIMIT_NPROC))", 7)
        self.assertEqual(res.status, "COMPLETED")
        self.assertIn("(7, 7)", out)

    @unittest.skipIf(os.geteuid() == 0, "root bypasses RLIMIT_NPROC; enforcement is only observable for a non-root uid")
    def test_fork_beyond_cap_is_refused_by_the_kernel(self) -> None:
        code = "import os\ntry:\n    os.fork()\n    print('FORKED')\nexcept OSError:\n    print('BLOCKED')"
        _res, out = self._run("np2", code, 1)
        self.assertIn("BLOCKED", out)


class ExecutableLoadTests(unittest.TestCase):
    """Gap 8 (AT-X2): an unreviewed generated executable cannot load; an approved one needs a valid signature."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.sk, self.pk = ed25519_generate_keypair()
        self.good = b"#!/bin/sh\necho ok\n"
        self.digest = hashlib.sha256(self.good).hexdigest()

    def sandbox(self, approvals):
        return GuestSandbox(
            immutable_inputs={}, scratch_root=Path(self._tmp.name) / "sb", allowed_tools=frozenset(), quotas=ResourceQuotas(1, 64, 1, 4096, 5),
            executable_approvals=approvals, executable_verify_fn=lambda m, s: ed25519_verify(self.pk, s, m))

    def test_unreviewed_tampered_badly_signed_and_hostile_paths_are_denied_with_audit(self) -> None:
        sig = ed25519_sign(self.sk, EXECUTABLE_APPROVAL_PREFIX + self.digest.encode())
        sb = self.sandbox({self.digest: sig})
        sb.write_scratch("gen/unreviewed.sh", b"#!/bin/sh\nrm -rf /\n")
        sb.write_scratch("gen/approved.sh", self.good)
        self.assertEqual(sb.load_executable("gen/approved.sh"), self.digest)
        for rel in ("gen/unreviewed.sh", "gen/missing.sh", "../x", "/etc/passwd", ""):
            with self.assertRaises(SandboxViolationError, msg=rel):
                sb.load_executable(rel)
        sb.write_scratch("gen/approved.sh", self.good + b"# tampered\n")  # same name, different bytes
        with self.assertRaises(SandboxViolationError):
            sb.load_executable("gen/approved.sh")
        wrong = self.sandbox({self.digest: ed25519_sign(self.sk, b"some other message")})
        wrong.write_scratch("gen/approved.sh", self.good)
        with self.assertRaises(SandboxViolationError):
            wrong.load_executable("gen/approved.sh")
        self.assertGreaterEqual(sum(1 for e in sb.audit_log if e.category == "exec_load" and not e.allowed), 6)
        with self.assertRaises(SandboxViolationError):  # no approvals configured at all: nothing loads
            bare = GuestSandbox(immutable_inputs={}, scratch_root=Path(self._tmp.name) / "bare", allowed_tools=frozenset(), quotas=ResourceQuotas(1, 64, 1, 4096, 5))
            bare.write_scratch("a.sh", self.good)
            bare.load_executable("a.sh")


class PairedCiBoundaryTests(unittest.TestCase):
    """Gap 10: a CI whose lower bound is exactly 0.0 does not promote."""

    @staticmethod
    def _arms(tid, fam, *, inc, ref, off):
        o = PairedArmObservation
        return [o(tid, fam, "s", True, "incumbent", inc, "ACCEPTED", False, False, 1.0),
                o(tid, fam, "s", True, "refined", ref, "ACCEPTED", True, False, 1.0),
                o(tid, fam, "s", True, "library_off", off, "ACCEPTED", False, False, 1.0)]

    def test_lower_bound_exactly_zero_blocks_promotion_and_negative_floor_is_invalid(self) -> None:
        obs = [x for i in range(2) for x in self._arms(f"a{i}", "fa", inc=False, ref=True, off=False)]
        obs += [x for i in range(2) for x in self._arms(f"b{i}", "fb", inc=True, ref=True, off=True)]
        a = evaluate_paired_arms(obs, tested_scope=("py",))
        self.assertEqual(a.incumbent_gain_ci95[0], 0.0)
        self.assertGreater(a.refined_pass_rate - a.incumbent_pass_rate, 0.05)  # point gain clears the useful minimum
        self.assertFalse(a.promote_within_tested_scope)
        self.assertIn("family_uncertainty_below_threshold", a.reason)
        with self.assertRaises(ValueError):
            evaluate_paired_arms(obs, tested_scope=("py",), min_ci95_lower=-0.1)


if __name__ == "__main__":
    unittest.main()
