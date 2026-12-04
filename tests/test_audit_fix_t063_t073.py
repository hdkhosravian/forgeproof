"""Regression tests from the T063-T073 audit (gateway claim/settlement/context/tools/resilience/profiles/portability/HTTP).

Verified here with fakes and loopback HTTP servers only. Nothing in this module talks to a real provider.
"""
from __future__ import annotations

import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.core.data_scope import DataLabel
from forgeproof.gateway import http_adapters
from forgeproof.gateway.context import OptionalExcerpt, TypedRestartState, preflight_native_context
from forgeproof.gateway.dispatch import EffectAlreadyClaimedError, GatewayClaimBoundary
from forgeproof.gateway.http_adapters import (
    AliasDriftError,
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    ProviderHttpError,
    qualify_live_http_profile,
)
from forgeproof.gateway.portability import ContextShortfallError, IsolatedRouteSession, MultiRouteResolver
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile, qualify_managed_solver
from forgeproof.gateway.resilience import ResilientGatewayRunner, aggregate_usage, reconcile_usage
from forgeproof.gateway.settlement import SettlementManager
from forgeproof.gateway.tools import ActionGrant, ActionPolicyDeniedError, ScopedToolDispatcher, ToolActionRequest
from forgeproof.storage.blobs import BlobStore


def _profile(pid="p1", endpoint="http://127.0.0.1:1/v1/messages", auth_ref="k1", model="m-exact", **kw) -> RouteProfile:
    base = dict(
        profile_id=pid, adapter_version="v1", endpoint=endpoint, auth_ref=auth_ref,
        credential_source="broker_api_key", requested_model="m", observed_effective_model=model,
        alias_expires_at_s=None, context_limit_tokens=100000, supported_modes=frozenset({"text", "tool"}),
        supports_lookup=False, supports_idempotency=False, settlement_unit="tokens", max_exposure_units=50000,
        allowed_compartments=frozenset({"A"}), enabled_roles=frozenset({"solver"}), evidence_digest="1" * 64,
    )
    base.update(kw)
    return RouteProfile(**base)


class _Server:
    """Loopback server whose per-request behavior is a callable(handler, body) -> None."""

    def __init__(self, behavior):
        self.bodies: list[dict] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_a):
                return

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode() or "{}")
                outer.bodies.append(body)
                behavior(self, body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url(self, path="/v1/messages"):
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _send_json(h, obj, status=200, headers=None):
    raw = json.dumps(obj).encode()
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(raw)))
    for k, v in (headers or {}).items():
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(raw)


def _anthropic_ok(h, body, *, stop="end_turn", content=None, model="m-exact", headers=None):
    _send_json(
        h,
        {
            "id": "msg_1", "model": model, "stop_reason": stop,
            "content": content if content is not None else [{"type": "text", "text": "hi"}],
            "usage": {"input_tokens": 3, "output_tokens": 2},
        },
        headers=headers,
    )


class GatewayFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.now = 1000.0
        self.clock = SuspendAwareClock(lambda: self.now, lambda: self.now, lambda: self.now, clock_uncertainty_s=0.0)
        self.journal = AuthorityJournal(
            self.root / "j" / "auth.log", self.root / "w" / "hw.json", BlobStore(self.root / "blobs"),
            domain_id="audit-gw", clock=lambda: self.now,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.leases = LeaseManager(self.journal, self.proj, self.clock)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED", "task-1", "admit:task-1",
            {"repository": "repo/demo", "principal": "owner-1", "release": "rel-1", "epoch_id": "ep-1",
             "deadline": 2000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.proj.replay()
        self.leases.issue_lease(
            lease_id="l1", task="task-1", epoch_id="ep-1", workload="wl-solver", incarnation=1,
            generation=1, request_deadline_s=1800, lease_deadline_s=1800, operation_key="lease-1",
        )
        self.res = ReservationLedger(self.journal, self.proj, pool_limits={"calls": 3})

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def prepare(self, key: str) -> None:
        self.res.prepare(
            effect_key=key, task="task-1", epoch_id="ep-1", incarnation=1, budget_pool="calls",
            amount=1, destination="haiku", payload={"k": key},
        )


class ClaimAndSettlementTests(GatewayFixture):
    def test_kill_after_request_keeps_exposure_reserved_and_blocks_second_dispatch(self) -> None:
        claim = GatewayClaimBoundary(self.journal, self.proj, self.leases)
        self.prepare("e1")
        sent: list[str] = []
        with self.assertRaises(RuntimeError):
            claim.dispatch_claimed(
                effect_key="e1", incarnation=1, lease_id="l1",
                send_fn=lambda c: sent.append(c.effect_key) or "resp",
                after_send_hook=lambda _r: (_ for _ in ()).throw(RuntimeError("crash after request")),
            )
        self.assertEqual(sent, ["e1"])
        with self.assertRaises(EffectAlreadyClaimedError):
            claim.dispatch_claimed(effect_key="e1", incarnation=1, lease_id="l1", send_fn=lambda c: sent.append("dup"))
        self.assertEqual(sent, ["e1"])
        self.assertEqual(self.res.remaining_capacity("calls"), 2)

    def test_send_failure_leaves_claimed_exposure_held(self) -> None:
        claim = GatewayClaimBoundary(self.journal, self.proj, self.leases)
        self.prepare("e1")
        with self.assertRaises(OSError):
            claim.dispatch_claimed(
                effect_key="e1", incarnation=1, lease_id="l1",
                send_fn=lambda c: (_ for _ in ()).throw(OSError("lost ack")),
            )
        self.assertTrue(self.res.has_blocking_ambiguity("task-1"))
        self.assertEqual(self.res.remaining_capacity("calls"), 2)

    def test_stale_worker_after_takeover_makes_zero_dispatches(self) -> None:
        claim = GatewayClaimBoundary(self.journal, self.proj, self.leases)
        self.prepare("e1")
        self.journal.mint_incarnation("inc-2", reason="takeover")
        sent: list[int] = []
        with self.assertRaises(Exception) as ctx:
            claim.dispatch_claimed(effect_key="e1", incarnation=1, lease_id="l1", send_fn=lambda c: sent.append(1))
        self.assertNotIsInstance(ctx.exception, AssertionError)
        self.assertEqual(sent, [])

    def test_two_boundaries_race_for_one_effect_exactly_one_dispatch(self) -> None:
        self.prepare("e1")
        sent: list[int] = []
        outcomes: list[str] = []
        barrier = threading.Barrier(2)

        def worker() -> None:
            boundary = GatewayClaimBoundary(self.journal, self.proj, self.leases)
            barrier.wait()
            try:
                boundary.dispatch_claimed(effect_key="e1", incarnation=1, lease_id="l1", send_fn=lambda c: sent.append(1))
                outcomes.append("ok")
            except EffectAlreadyClaimedError:
                outcomes.append("dup")

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(sorted(outcomes), ["dup", "ok"])
        self.assertEqual(sent, [1])

    def test_lost_ack_reconcile_edge_cases(self) -> None:
        claim = GatewayClaimBoundary(self.journal, self.proj, self.leases)
        sm = SettlementManager(self.journal, self.proj)
        for key in ("e1", "e2", "e3"):
            self.prepare(key)
            claim.claim_once(effect_key=key, incarnation=1, lease_id="l1")

        # Lookup raising or answering APPLIED without an observed provider id never releases or retries.
        r1 = sm.reconcile_lost_ack(effect_key="e1", task="task-1", supports_lookup=True,
                                   lookup_fn=lambda _k: (_ for _ in ()).throw(TimeoutError("x")))
        self.assertEqual(r1.settlement, "UNKNOWN_EFFECT")
        self.assertFalse(r1.capacity_released)
        self.assertFalse(sm.can_retry("e1"))
        r2 = sm.reconcile_lost_ack(effect_key="e2", task="task-1", supports_lookup=True, lookup_fn=lambda _k: ("APPLIED", ""))
        self.assertEqual(r2.settlement, "UNKNOWN_EFFECT")
        self.assertFalse(r2.retry_permitted)

        # A proven APPLIED is terminal: reconciling again must not query the provider or downgrade it.
        sm.settle(effect_key="e3", task="task-1", settlement="APPLIED", provider_id="req-A")
        calls: list[str] = []
        r3 = sm.reconcile_lost_ack(effect_key="e3", task="task-1", supports_lookup=True,
                                   lookup_fn=lambda k: calls.append(k) or ("ABSENT", ""))
        self.assertEqual((r3.settlement, r3.provider_id, calls), ("APPLIED", "req-A", []))
        # ...and it cannot be re-bound to another provider id through a different operation key.
        with self.assertRaises(ValueError):
            sm.settle(effect_key="e3", task="task-1", settlement="APPLIED", provider_id="req-B", operation_key="other-op")
        self.assertEqual(self.res.remaining_capacity("calls"), 0)


class ContextTests(unittest.TestCase):
    STATE = TypedRestartState("t", "c-v1", ("ADR-1",), ("chk-1", "chk-2"), ("eff-1",), (("call-1", "ok"),))

    def _kw(self, **over):
        kw = dict(system_policy="p", restart_state=self.STATE, tool_schemas_json="{}",
                  optional_excerpts=[OptionalExcerpt("x", 1, "a", "v1")], context_limit_tokens=500, output_reserve_tokens=50)
        kw.update(over)
        return kw

    def test_duplicate_ids_bad_pairs_and_broken_estimator_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            preflight_native_context(**self._kw(optional_excerpts=[OptionalExcerpt("x", 1, "a", "v"), OptionalExcerpt("x", 2, "b", "v")]))
        dup_pairs = TypedRestartState("t", "c", (), (), (), (("c1", "a"), ("c1", "b")))
        with self.assertRaises(ValueError):
            preflight_native_context(**self._kw(restart_state=dup_pairs))
        with self.assertRaises(ValueError):
            preflight_native_context(**self._kw(token_estimator=lambda _t: -5))
        with self.assertRaises(ValueError):
            preflight_native_context(**self._kw(token_estimator=lambda _t: 1.5))

    def test_mandatory_overflow_keeps_every_obligation_and_drops_all_optional(self) -> None:
        r = preflight_native_context(**self._kw(system_policy="x" * 5000))
        self.assertEqual(r.status, "CONTEXT_SHORTFALL")
        self.assertEqual((r.unresolved_check_ids, r.pending_effect_keys), (("chk-1", "chk-2"), ("eff-1",)))
        self.assertIsNone(r.assembled_envelope)


class ToolPolicyTests(GatewayFixture):
    LBL = DataLabel("internal", frozenset({"A"}), frozenset({"s1", "sB"}), frozenset(), frozenset({"wl-solver"}),
                    frozenset({"solve"}), frozenset({"haiku"}))

    def _grant(self, **over) -> ActionGrant:
        kw = dict(audience="aud", workload="wl-solver", route="haiku", tenant="t", task="task-1", profile="p",
                  release="rel-1", epoch_id="ep-1", incarnation=1, lease_id="l1", allowed_tools=frozenset({"repo.read"}),
                  target_classification="internal", target_compartments=frozenset({"A"}), target_reader="wl-solver",
                  target_purpose="solve", target_destination="haiku", live_active_sources=frozenset({"s1", "sB"}))
        kw.update(over)
        return ActionGrant(**kw)

    def _req(self) -> ToolActionRequest:
        return ToolActionRequest("aud", "wl-solver", "haiku", "task-1", "repo.read", {}, self.LBL)

    def test_data_grant_dimensions_release_and_live_revocation_all_deny_with_zero_dispatch(self) -> None:
        d = ScopedToolDispatcher(self.proj, self.leases)
        cases = [
            self._grant(target_classification="public"),                 # restricted output through a public route
            self._grant(target_compartments=frozenset()),               # missing compartment
            self._grant(target_reader="someone-else"),
            self._grant(target_purpose="other"),
            self._grant(target_destination="elsewhere"),
            self._grant(live_active_sources=frozenset({"s1"})),         # source ACL revoked in the grant snapshot
            self._grant(release="rel-OTHER"),                           # grant not tied to the epoch release
            self._grant(incarnation=2),                                 # stale incarnation
        ]
        for g in cases:
            with self.assertRaises(ActionPolicyDeniedError):
                d.execute_action(grant=g, request=self._req(), executor_fn=lambda _r: "x")
        self.assertEqual(d.dispatch_count, 0)
        self.assertEqual(d.execute_action(grant=self._grant(), request=self._req(), executor_fn=lambda _r: "ok"), "ok")

    def test_mid_session_revocation_is_rechecked_on_every_action(self) -> None:
        live = {"s1", "sB"}
        d = ScopedToolDispatcher(self.proj, self.leases, live_sources_fn=lambda: frozenset(live))
        self.assertEqual(d.execute_action(grant=self._grant(), request=self._req(), executor_fn=lambda _r: 1), 1)
        live.discard("sB")  # revoke B while the grant snapshot still lists it
        with self.assertRaises(ActionPolicyDeniedError):
            d.execute_action(grant=self._grant(), request=self._req(), executor_fn=lambda _r: 2)
        self.assertEqual(d.dispatch_count, 1)


class ResilienceTests(unittest.TestCase):
    def _runner(self, **kw):
        sleeps: list[int] = []
        return ResilientGatewayRunner(clock_ms=lambda: 0, sleep_ms=sleeps.append, base_backoff_ms=10, **kw), sleeps

    def test_5xx_is_not_blindly_retried_without_destination_idempotency(self) -> None:
        runner, sleeps = self._runner()
        calls: list[int] = []

        def call(a: int) -> dict:
            calls.append(a)
            return {"http_status": 503, "usage": {"input_tokens": 1, "output_tokens": 1}}

        out = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call)
        self.assertEqual((out.status, out.total_submissions, calls, sleeps), ("UNKNOWN_HELD", 1, [1], []))
        out2 = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call, destination_idempotent=True)
        self.assertEqual(out2.total_submissions, 3)
        self.assertEqual(out2.status, "UNKNOWN_HELD")  # still never claimed absent

    def test_429_retries_and_exhaustion_is_proven_absent(self) -> None:
        runner, sleeps = self._runner()
        out = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=lambda a: {"http_status": 429})
        self.assertEqual((out.status, out.total_submissions, sleeps), ("EXHAUSTED_ABSENT", 3, [10, 20]))
        self.assertEqual(len(out.attempts), 3)

    def test_lost_response_is_recorded_as_a_submission_and_held(self) -> None:
        runner, _ = self._runner()

        def call(_a: int) -> dict:
            raise ProviderHttpError("transport", status_code=None, disposition="UNKNOWN_EFFECT")

        out = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call)
        self.assertEqual((out.status, out.total_submissions, out.attempts[0].status), ("UNKNOWN_HELD", 1, "TRANSPORT_UNKNOWN"))
        self.assertEqual(out.reconciled_usage.disposition, "UNKNOWN")

    def test_typed_http_error_status_flows_into_the_retry_policy(self) -> None:
        runner, _ = self._runner()

        def call(a: int) -> dict:
            if a == 1:
                raise ProviderHttpError("rate", status_code=429, retryable=True, disposition="ABSENT")
            return {"http_status": 200, "payload": "ok", "usage": {"input_tokens": 1, "output_tokens": 1}}

        out = runner.run(deadline_ms=10**6, is_canceled=lambda: False, call_fn=call)
        self.assertEqual((out.status, out.total_submissions), ("APPLIED", 2))

    def test_cancel_and_deadline_before_first_call_make_zero_submissions(self) -> None:
        runner, _ = self._runner()
        calls: list[int] = []
        out = runner.run(deadline_ms=10**6, is_canceled=lambda: True, call_fn=lambda a: calls.append(a) or {})
        self.assertEqual((out.status, out.total_submissions, calls), ("CANCELED_HELD", 0, []))
        out = runner.run(deadline_ms=0, is_canceled=lambda: False, call_fn=lambda a: calls.append(a) or {})
        self.assertEqual((out.status, out.total_submissions, calls), ("DEADLINE_HELD", 0, []))

    def test_invalid_bounds_and_all_unknown_usage_stay_unknown(self) -> None:
        for bad in (0, -1, True):
            with self.assertRaises(ValueError):
                ResilientGatewayRunner(clock_ms=lambda: 0, max_attempts=bad)
        unk = reconcile_usage(None)
        self.assertEqual(aggregate_usage([unk, unk]).disposition, "UNKNOWN")
        self.assertEqual(aggregate_usage([unk, reconcile_usage({"input_tokens": 1, "output_tokens": 1})]).disposition, "PARTIAL_UNKNOWN")


class ProfileAndPortabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = ProfileBroker(allowlisted_profiles={"big", "small", "nogrant"}, clock=lambda: 1.0)
        self.broker.register_profile(_profile("small", auth_ref="ks", context_limit_tokens=400, model="ms"), broker_credential_ref="v:s")
        self.broker.register_profile(_profile("big", auth_ref="kb", context_limit_tokens=100000, model="mb"), broker_credential_ref="v:b")
        self.broker.register_profile(
            _profile("nogrant", auth_ref="kn", context_limit_tokens=100000, model="mn", allowed_compartments=frozenset({"B"})),
            broker_credential_ref="v:n",
        )

    def test_shared_auth_ref_and_unknown_catalog_id_are_rejected(self) -> None:
        with self.assertRaises(RouteAuthorizationError):
            self.broker.register_profile(_profile("big2", auth_ref="ks"), broker_credential_ref="v:x")
        for pid in ("not-in-catalog", "big2"):
            with self.assertRaises(RouteAuthorizationError):
                self.broker.authorize_route(requested_profile_id=pid, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool")

    def test_resolver_rejects_wrong_data_grant_disabled_role_and_forged_sessions(self) -> None:
        r = MultiRouteResolver(self.broker)
        r.register_adapter("ad", lambda p, pay: {"effective_model": p.observed_effective_model, "units": 1})
        for pid in ("small", "big", "nogrant"):
            r.bind_profile_adapter(pid, "ad")
        kw = dict(task="t1", requested_operation="tool")
        with self.assertRaises(RouteAuthorizationError):
            r.open_session(profile_id="nogrant", role="solver", required_compartments=frozenset({"A"}), **kw)
        with self.assertRaises(RouteAuthorizationError):
            r.open_session(profile_id="big", role="proposer", required_compartments=frozenset({"A"}), **kw)
        s_small = r.open_session(profile_id="small", role="solver", required_compartments=frozenset({"A"}), **kw)
        s_big = r.open_session(profile_id="big", role="solver", required_compartments=frozenset({"A"}), **kw)
        # A forged session that borrows another route's ledger or adapter is refused.
        forged = IsolatedRouteSession("big", s_small.session_namespace, s_small.accounting_namespace, "ad", "mb")
        with self.assertRaises(RouteAuthorizationError):
            r.invoke(session=forged, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={})
        self.assertEqual(r.accounting_entries(s_small.accounting_namespace), ())
        r.invoke(session=s_big, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={})

    def test_namespaces_do_not_collide_when_ids_contain_the_delimiter(self) -> None:
        broker = ProfileBroker(allowlisted_profiles={"a", "a:b"}, clock=lambda: 1.0)
        broker.register_profile(_profile("a", auth_ref="k-a", model="ma"), broker_credential_ref="v:a")
        broker.register_profile(_profile("a:b", auth_ref="k-ab", model="mab"), broker_credential_ref="v:ab")
        r = MultiRouteResolver(broker)
        r.register_adapter("ad", lambda p, pay: {})
        r.bind_profile_adapter("a", "ad")
        r.bind_profile_adapter("a:b", "ad")
        kw = dict(role="solver", required_compartments=frozenset({"A"}), requested_operation="tool")
        s1 = r.open_session(profile_id="a", task="b:c", **kw)
        s2 = r.open_session(profile_id="a:b", task="c", **kw)
        self.assertNotEqual(s1.session_namespace, s2.session_namespace)
        self.assertNotEqual(s1.accounting_namespace, s2.accounting_namespace)

    def test_oversized_payload_without_preflight_never_reaches_the_adapter(self) -> None:
        r = MultiRouteResolver(self.broker)
        seen: list[int] = []
        r.register_adapter("ad", lambda p, pay: seen.append(1) or {"effective_model": p.observed_effective_model})
        r.bind_profile_adapter("small", "ad")
        s = r.open_session(profile_id="small", role="solver", task="t", required_compartments=frozenset({"A"}), requested_operation="text")
        with self.assertRaises(ContextShortfallError):
            r.invoke(session=s, role="solver", required_compartments=frozenset({"A"}), requested_operation="text", payload={"p": "x" * 5000})
        self.assertEqual(seen, [])

    def test_larger_context_fallback_only_through_authorized_candidates(self) -> None:
        r = MultiRouteResolver(self.broker)
        r.register_adapter("ad", lambda p, pay: {"effective_model": p.observed_effective_model})
        for pid in ("small", "big", "nogrant"):
            r.bind_profile_adapter(pid, "ad")
        state = TypedRestartState("t", "c", ("ADR-1",), ("chk-1",), ("eff-1",), ())
        inputs = dict(system_policy="x" * 3000, restart_state=state, tool_schemas_json="{}", optional_excerpts=[], output_reserve_tokens=50)
        common = dict(role="solver", task="t", required_compartments=frozenset({"A"}), requested_operation="tool", preflight_inputs=inputs)
        sess, pf = r.open_session_for_context(candidate_profile_ids=["small", "big"], **common)
        self.assertEqual((sess.profile_id, pf.status), ("big", "FIT"))
        # The only larger route lacks the data grant: no silent fallback, obligations stay intact.
        with self.assertRaises(ContextShortfallError) as ctx:
            r.open_session_for_context(candidate_profile_ids=["small", "nogrant"], **common)
        self.assertEqual(ctx.exception.preflight.unresolved_check_ids, ("chk-1",))
        self.assertEqual(ctx.exception.preflight.pending_effect_keys, ("eff-1",))
        with self.assertRaises(RouteAuthorizationError):
            r.open_session_for_context(candidate_profile_ids=["nogrant"], **common)

    def test_drift_is_held_not_measured_and_alternate_revocation_keeps_primary(self) -> None:
        r = MultiRouteResolver(self.broker)
        r.register_adapter("drift", lambda p, pay: {"effective_model": "other", "provider_request_id": "req-1", "usage": {"input_tokens": 4}})
        r.register_adapter("ok", lambda p, pay: {"effective_model": p.observed_effective_model, "units": 1})
        r.bind_profile_adapter("small", "drift")
        r.bind_profile_adapter("big", "ok")
        s_small = r.open_session(profile_id="small", role="solver", task="t", required_compartments=frozenset({"A"}), requested_operation="tool")
        s_big = r.open_session(profile_id="big", role="solver", task="t", required_compartments=frozenset({"A"}), requested_operation="tool")
        with self.assertRaises(RouteAuthorizationError):
            r.invoke(session=s_small, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={})
        self.assertEqual(r.accounting_entries(s_small.accounting_namespace), ())
        held = r.held_entries(s_small.accounting_namespace)
        self.assertEqual((held[0]["settlement"], held[0]["usage_disposition"]), ("APPLIED", "UNKNOWN"))
        self.broker.revoke_profile("small")
        with self.assertRaises(RouteAuthorizationError):
            r.invoke(session=s_small, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={})
        r.invoke(session=s_big, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={})

    def test_qualification_records_probe_failures_and_requires_enabled_solver(self) -> None:
        good = {"benign_tool": {"tool_echo_ok": True, "effective_model": "ms", "terminal_marker": "complete", "quotas": {"x-ratelimit-limit": "9"}},
                "cancel": {"canceled": True}, "settlement": {"settlement": "UNKNOWN_EFFECT"}}
        prof = _profile("small", model="ms")
        rep = qualify_managed_solver(profile=prof, probe_fn=lambda k: good[k])
        self.assertTrue(rep.qualified)
        self.assertEqual((rep.settlement_disposition, rep.quotas), ("UNKNOWN_EFFECT", (("x-ratelimit-limit", "9"),)))
        self.assertIn("stream", rep.disabled_operations)

        def boom(kind: str) -> dict:
            if kind == "benign_tool":
                raise ProviderHttpError("HTTP 400", status_code=400, disposition="ABSENT")
            return good[kind]

        bad = qualify_managed_solver(profile=prof, probe_fn=boom)
        self.assertFalse(bad.qualified)
        self.assertIn("tool", bad.disabled_operations)
        self.assertTrue(bad.errors and "benign_tool" in bad.errors[0])
        no_role = qualify_managed_solver(profile=_profile("small", model="ms", enabled_roles=frozenset({"proposer"})), probe_fn=lambda k: good[k])
        self.assertFalse(no_role.qualified)


class HttpAdapterTests(unittest.TestCase):
    SECRET = "sk-test-SECRET"

    def setUp(self) -> None:
        self.servers: list[_Server] = []

    def tearDown(self) -> None:
        for s in self.servers:
            s.close()

    def serve(self, behavior) -> _Server:
        s = _Server(behavior)
        self.servers.append(s)
        return s

    def adapter(self, **kw):
        return AnthropicMessagesAdapter(broker_secrets={"k1": self.SECRET}, timeout_s=kw.pop("timeout_s", 5.0), **kw)

    def test_endpoint_policy_blocks_cleartext_remote_userinfo_and_link_local_before_any_secret_leaves(self) -> None:
        for url in (
            "http://api.example.com/v1/messages",            # cleartext beyond loopback
            "http://127.0.0.1.evil.example/v1/messages",     # look-alike host
            "https://user:pw@api.example.com/v1/messages",   # embedded credentials
            "https://169.254.169.254/latest/meta-data",      # link-local metadata service
            "https://api.example.com:notaport/v1",
            "ftp://api.example.com/x",
        ):
            with self.assertRaises(RouteAuthorizationError, msg=url) as ctx:
                self.adapter().invoke(_profile(endpoint=url), {"prompt": "hi"})
            self.assertNotIn(self.SECRET, str(ctx.exception))

    def test_redirect_is_refused_and_target_never_contacted_nor_echoed(self) -> None:
        target = self.serve(lambda h, b: _anthropic_ok(h, b))

        def redirect(h, _b):
            h.send_response(307)
            h.send_header("Location", f"{target.url()}?key=leak")
            h.send_header("Content-Length", "0")
            h.end_headers()

        src = self.serve(redirect)
        with self.assertRaises(ProviderHttpError) as ctx:
            self.adapter().invoke(_profile(endpoint=src.url()), {"prompt": "hi"})
        self.assertEqual(ctx.exception.disposition, "UNKNOWN_EFFECT")
        self.assertNotIn("leak", str(ctx.exception))
        self.assertEqual(target.bodies, [])

    def test_ambient_proxy_never_receives_the_request(self) -> None:
        sink = socket.socket()
        sink.bind(("127.0.0.1", 0))
        sink.listen(5)
        sink.settimeout(0.5)
        srv = self.serve(lambda h, b: _anthropic_ok(h, b))
        try:
            env = {"HTTP_PROXY": f"http://127.0.0.1:{sink.getsockname()[1]}", "http_proxy": f"http://127.0.0.1:{sink.getsockname()[1]}"}
            with mock.patch.dict(os.environ, env):
                os.environ.pop("NO_PROXY", None)
                os.environ.pop("no_proxy", None)
                res = self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
            self.assertEqual(res.settlement, "APPLIED")
            with self.assertRaises(socket.timeout):
                sink.accept()
        finally:
            sink.close()

    def test_oversize_truncated_chunked_slow_and_unexpected_status_settle_unknown(self) -> None:
        def big(h, _b):
            h.send_response(200)
            h.end_headers()
            h.wfile.write(b" " * (http_adapters.MAX_HTTP_RESPONSE_BYTES + 10))

        def truncated(h, _b):
            h.send_response(200)
            h.send_header("Transfer-Encoding", "chunked")
            h.end_headers()
            h.wfile.write(b"64\r\n{\"id\":")  # promises 100 bytes, then the connection drops

        def accepted(h, _b):
            _send_json(h, {"id": "x"}, status=202)

        for behavior in (big, truncated, accepted):
            srv = self.serve(behavior)
            with self.assertRaises(ProviderHttpError) as ctx:
                self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
            self.assertEqual(ctx.exception.disposition, "UNKNOWN_EFFECT", behavior.__name__)

        def drip(h, _b):
            h.send_response(200)
            h.end_headers()
            try:
                for _ in range(40):
                    h.wfile.write(b" ")
                    h.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                pass

        srv = self.serve(drip)
        started = time.monotonic()
        with self.assertRaises(ProviderHttpError):
            http_adapters._http_post_json(srv.url(), {"Content-Type": "application/json"}, {}, timeout_s=2.0, total_timeout_s=0.3)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_status_dispositions_only_429_is_retryable_and_5xx_is_unknown(self) -> None:
        expected = {400: ("ABSENT", False), 401: ("ABSENT", False), 429: ("ABSENT", True), 500: ("UNKNOWN_EFFECT", False),
                    502: ("UNKNOWN_EFFECT", False), 529: ("UNKNOWN_EFFECT", False)}
        for code, (disp, retry) in expected.items():
            srv = self.serve(lambda h, _b, c=code: _send_json(h, {"error": "x"}, status=c))
            with self.assertRaises(ProviderHttpError) as ctx:
                self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
            self.assertEqual((ctx.exception.disposition, ctx.exception.retryable), (disp, retry), code)

    def test_truncated_generation_never_surfaces_tool_calls(self) -> None:
        srv = self.serve(lambda h, b: _anthropic_ok(h, b, stop="max_tokens", content=[{"type": "tool_use", "id": "t1", "name": "echo", "input": {"a": 1}}]))
        res = self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
        self.assertEqual((res.terminal_marker, res.tool_calls), ("max_tokens", ()))

        def openai_truncated(h, _b):
            _send_json(h, {"id": "c1", "model": "m-exact", "choices": [{"finish_reason": "length", "message": {"content": "", "tool_calls": [
                {"id": "x", "type": "function", "function": {"name": "echo", "arguments": "{\"a\":"}}]}}]})

        srv2 = self.serve(openai_truncated)
        res2 = OpenAICompatibleAdapter(broker_secrets={"k1": self.SECRET}).invoke(_profile(endpoint=srv2.url()), {"prompt": "hi"})
        self.assertEqual((res2.terminal_marker, res2.tool_calls), ("length", ()))

    def test_malformed_complete_tool_call_is_rejected(self) -> None:
        srv = self.serve(lambda h, b: _anthropic_ok(h, b, stop="tool_use", content=[{"type": "tool_use", "id": "", "name": "echo", "input": {}}]))
        with self.assertRaises(ProviderHttpError):
            self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})

    def test_alias_drift_keeps_the_billed_evidence(self) -> None:
        srv = self.serve(lambda h, b: _anthropic_ok(h, b, model="surprise-model"))
        with self.assertRaises(RouteAuthorizationError) as ctx:
            self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
        exc = ctx.exception
        self.assertIsInstance(exc, AliasDriftError)
        self.assertEqual((exc.provider_request_id, exc.settlement, exc.usage["input_tokens"]), ("msg_1", "APPLIED", 3))

    def test_cancel_racing_the_response_grants_no_late_authority(self) -> None:
        srv = self.serve(lambda h, b: _anthropic_ok(h, b, stop="tool_use", content=[{"type": "tool_use", "id": "t1", "name": "echo", "input": {}}]))
        flips = iter([False, True])
        res = self.adapter().invoke(_profile(endpoint=srv.url()), {"prompt": "hi"}, is_canceled=lambda: next(flips))
        self.assertEqual((res.terminal_marker, res.tool_calls, res.text, res.settlement), ("canceled", (), "", "APPLIED"))
        self.assertEqual(res.provider_request_id, "msg_1")

    def test_exposure_bound_and_secret_hygiene_before_any_request(self) -> None:
        srv = self.serve(lambda h, b: _anthropic_ok(h, b))
        with self.assertRaises(RouteAuthorizationError):
            self.adapter().invoke(_profile(endpoint=srv.url(), max_exposure_units=100), {"max_tokens": 101, "prompt": "hi"})
        bad = AnthropicMessagesAdapter(broker_secrets={"k1": "sk-abc\r\nX-Evil: 1"})
        with self.assertRaises(RouteAuthorizationError) as ctx:
            bad.invoke(_profile(endpoint=srv.url()), {"prompt": "hi"})
        self.assertNotIn("sk-abc", str(ctx.exception))
        self.assertEqual(srv.bodies, [])

    def test_quota_headers_are_captured_and_qualification_uses_valid_provider_tool_shapes(self) -> None:
        def behavior(h, b):
            if b.get("tools") and not any(
                isinstance(m.get("content"), list) for m in b["messages"]
            ):
                _anthropic_ok(h, b, stop="tool_use", content=[{"type": "tool_use", "id": "t1", "name": "echo", "input": {"text": "x"}}],
                              headers={"anthropic-ratelimit-requests-remaining": "41", "x-unrelated": "no"})
            else:
                _anthropic_ok(h, b)

        srv = self.serve(behavior)
        prof = _profile(endpoint=srv.url())
        rep = qualify_live_http_profile(profile=prof, adapter=self.adapter())
        self.assertTrue(rep.qualified, rep.errors)
        self.assertIn(("anthropic-ratelimit-requests-remaining", "41"), rep.quotas)
        self.assertIn("inflight_cancel", rep.disabled_operations)
        first, second = srv.bodies[0], srv.bodies[1]
        self.assertIn("input_schema", first["tools"][0])                         # Anthropic rejects tools without a schema
        self.assertEqual(first["tool_choice"], {"type": "tool", "name": "echo"})
        self.assertIn("tools", second)                                           # history with tool_use needs the tool defs
        self.assertEqual(second["messages"][-1]["content"][0]["type"], "tool_result")

        oa = self.serve(lambda h, b: _send_json(h, {"id": "c", "model": "m-exact", "choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]}))
        OpenAICompatibleAdapter(broker_secrets={"k1": self.SECRET}).invoke(_profile(endpoint=oa.url()), {"prompt": "x"})
        self.assertEqual(oa.bodies[0]["max_tokens"], 1024)                       # bounded output, not provider default


if __name__ == "__main__":
    unittest.main()
