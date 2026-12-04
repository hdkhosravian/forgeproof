"""Acceptance and regression tests for T063–T073 (Managed Haiku gateway, context, tools, resilience, portability)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.core.data_scope import DataLabel, ScopedContinuation
from forgeproof.gateway.context import OptionalExcerpt, TypedRestartState, preflight_native_context
from forgeproof.gateway.dispatch import EffectAlreadyClaimedError, GatewayClaimBoundary
from forgeproof.gateway.portability import MultiRouteResolver
from forgeproof.gateway.profiles import (
    ProfileBroker,
    RouteAuthorizationError,
    RouteProfile,
    qualify_managed_solver,
)
from forgeproof.gateway.resilience import ResilientGatewayRunner, reconcile_usage
from forgeproof.gateway.settlement import SettlementManager
from forgeproof.gateway.tools import ActionGrant, ActionPolicyDeniedError, ScopedToolDispatcher, ToolActionRequest
from forgeproof.storage.blobs import BlobStore


class S3S4GatewayPortabilityTests(unittest.TestCase):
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
            domain_id="s3-gw",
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
                "principal": "owner-1",
                "release": "rel-1",
                "epoch_id": "ep-1",
                "deadline": 2000,
                "scope": ["a.py"],
                "criteria": ["c1"],
            },
            incarnation=1,
        )
        self.proj.replay()
        self.leases.issue_lease(
            lease_id="l1",
            task="task-1",
            epoch_id="ep-1",
            workload="wl-solver",
            incarnation=1,
            generation=1,
            request_deadline_s=1800,
            lease_deadline_s=1800,
            operation_key="lease-1",
        )

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def test_t063_t064_claim_once_kills_settlement_and_retry_gating(self) -> None:
        res = ReservationLedger(self.journal, self.proj, pool_limits={"calls": 2})
        claim = GatewayClaimBoundary(self.journal, self.proj, self.leases)
        settle = SettlementManager(self.journal, self.proj)

        res.prepare(
            effect_key="eff-1",
            task="task-1",
            epoch_id="ep-1",
            incarnation=1,
            budget_pool="calls",
            amount=1,
            destination="haiku",
            payload={"step": 1},
        )
        dispatches = [0]

        # Kill BEFORE claim -> zero dispatches, effect remains PREPARED.
        with self.assertRaises(RuntimeError):
            claim.dispatch_claimed(
                effect_key="eff-1",
                incarnation=1,
                lease_id="l1",
                send_fn=lambda c: dispatches.__setitem__(0, dispatches[0] + 1),
                before_claim_hook=lambda: (_ for _ in ()).throw(RuntimeError("crash before claim")),
            )
        self.assertEqual(dispatches[0], 0)

        # Stale incarnation makes zero dispatches.
        with self.assertRaises(FenceViolationError):
            claim.dispatch_claimed(
                effect_key="eff-1",
                incarnation=0,
                lease_id="l1",
                send_fn=lambda c: dispatches.__setitem__(0, dispatches[0] + 1),
            )
        self.assertEqual(dispatches[0], 0)

        # Kill AFTER claim -> claimed once, duplicate claim denied, exposure still held!
        with self.assertRaises(RuntimeError):
            claim.dispatch_claimed(
                effect_key="eff-1",
                incarnation=1,
                lease_id="l1",
                send_fn=lambda c: dispatches.__setitem__(0, dispatches[0] + 1),
                after_claim_hook=lambda _c: (_ for _ in ()).throw(RuntimeError("crash after claim")),
            )
        self.assertEqual(dispatches[0], 0)
        with self.assertRaises(EffectAlreadyClaimedError):
            claim.claim_once(effect_key="eff-1", incarnation=1, lease_id="l1")
        self.assertEqual(res.remaining_capacity("calls"), 1)

        # Lost ACK reconciliation: inconclusive holds UNKNOWN_EFFECT & blocks retry without idempotency.
        rec_unk = settle.reconcile_lost_ack(effect_key="eff-1", task="task-1", supports_lookup=False)
        self.assertEqual(rec_unk.settlement, "UNKNOWN_EFFECT")
        self.assertFalse(rec_unk.capacity_released)
        self.assertFalse(settle.can_retry("eff-1", provider_idempotency_active=False))
        self.assertTrue(settle.can_retry("eff-1", provider_idempotency_active=True))

        # Proven ABSENT via lookup releases capacity and permits retry!
        res.prepare(
            effect_key="eff-2",
            task="task-1",
            epoch_id="ep-1",
            incarnation=1,
            budget_pool="calls",
            amount=1,
            destination="haiku",
            payload={"step": 2},
        )
        claim.claim_once(effect_key="eff-2", incarnation=1, lease_id="l1")
        rec_abs = settle.reconcile_lost_ack(
            effect_key="eff-2",
            task="task-1",
            supports_lookup=True,
            lookup_fn=lambda _k: ("ABSENT", ""),
            live_incarnation=1,  # releasing capacity needs the live fence (T063/T064)
        )
        self.assertEqual(rec_abs.settlement, "ABSENT")
        self.assertTrue(rec_abs.capacity_released)
        self.assertTrue(settle.can_retry("eff-2"))
        self.assertEqual(res.remaining_capacity("calls"), 1)

    def test_t065_context_preflight_trimming_and_mandatory_overflow(self) -> None:
        state = TypedRestartState(
            task="task-1",
            contract_ref="contract-v1",
            adr_refs=("ADR-0002", "ADR-0011"),
            unresolved_check_ids=("chk-1", "chk-2"),
            pending_effect_keys=("eff-1",),
            paired_tool_results=(("tool-1", "ok"),),
        )
        excerpts = [
            OptionalExcerpt("ex-important", priority=1, text="a" * 30, source_version="v1"),
            OptionalExcerpt("ex-low", priority=10, text="b" * 300, source_version="v1"),
        ]
        fit = preflight_native_context(
            system_policy="immutable-policy",
            restart_state=state,
            tool_schemas_json='{"tools":[]}',
            optional_excerpts=excerpts,
            context_limit_tokens=200,
            output_reserve_tokens=40,
        )
        self.assertEqual(fit.status, "FIT")
        self.assertEqual(fit.included_excerpts, ("ex-important",))
        self.assertEqual(fit.trimmed_excerpts, ("ex-low",))
        self.assertEqual(fit.unresolved_check_ids, ("chk-1", "chk-2"))

        shortfall = preflight_native_context(
            system_policy="x" * 600,
            restart_state=state,
            tool_schemas_json='{"tools":[]}',
            optional_excerpts=excerpts,
            context_limit_tokens=100,
            output_reserve_tokens=20,
        )
        self.assertEqual(shortfall.status, "CONTEXT_SHORTFALL")
        self.assertEqual(shortfall.unresolved_check_ids, ("chk-1", "chk-2"))
        self.assertEqual(shortfall.pending_effect_keys, ("eff-1",))

    def test_t066_t067_scoped_tool_dimensions_and_resilience_faults(self) -> None:
        lbl = DataLabel("internal", frozenset({"A"}), frozenset({"s1"}), frozenset(), frozenset({"wl-solver"}), frozenset({"solve"}), frozenset({"haiku"}))
        cont = ScopedContinuation("c1", "ten-1", "task-1", "prof-h", "haiku", "rel-1", lbl, "opaque-tok")
        grant = ActionGrant(
            audience="aud-1",
            workload="wl-solver",
            route="haiku",
            tenant="ten-1",
            task="task-1",
            profile="prof-h",
            release="rel-1",
            epoch_id="ep-1",
            incarnation=1,
            lease_id="l1",
            allowed_tools=frozenset({"repo.read"}),
            target_classification="internal",
            target_compartments=frozenset({"A"}),
            target_reader="wl-solver",
            target_purpose="solve",
            target_destination="haiku",
            live_active_sources=frozenset({"s1"}),
        )
        dispatcher = ScopedToolDispatcher(self.proj, self.leases)

        # Vary one grant dimension at a time -> ALL must fail with zero dispatches!
        bad_requests = [
            ToolActionRequest("wrong-aud", "wl-solver", "haiku", "task-1", "repo.read", {}, lbl, cont),
            ToolActionRequest("aud-1", "wrong-wl", "haiku", "task-1", "repo.read", {}, lbl, cont),
            ToolActionRequest("aud-1", "wl-solver", "wrong-route", "task-1", "repo.read", {}, lbl, cont),
            ToolActionRequest("aud-1", "wl-solver", "haiku", "other-task", "repo.read", {}, lbl, cont),
            ToolActionRequest("aud-1", "wl-solver", "haiku", "task-1", "shell.exec", {}, lbl, cont),
            ToolActionRequest("aud-1", "wl-solver", "haiku", "task-1", "repo.read", {}, lbl, ScopedContinuation("c2", "ten-1", "other-task", "prof-h", "haiku", "rel-1", lbl, "tok")),
        ]
        for bad in bad_requests:
            with self.assertRaises(ActionPolicyDeniedError):
                dispatcher.execute_action(grant=grant, request=bad, executor_fn=lambda _r: "executed")
        self.assertEqual(dispatcher.dispatch_count, 0)

        # Valid benign round trip completes once.
        good = ToolActionRequest("aud-1", "wl-solver", "haiku", "task-1", "repo.read", {"path": "a.py"}, lbl, cont)
        out = dispatcher.execute_action(grant=grant, request=good, executor_fn=lambda _r: {"ok": True})
        self.assertEqual(out, {"ok": True})
        self.assertEqual(dispatcher.dispatch_count, 1)

        # T067: Bounded retries + partial usage + cancellation fencing.
        now_ms = [1000]
        sleeps: list[int] = []
        runner = ResilientGatewayRunner(clock_ms=lambda: now_ms[0], sleep_ms=sleeps.append, max_attempts=3, base_backoff_ms=50)

        def flaky(attempt: int) -> dict:
            if attempt < 3:
                return {"http_status": 429, "usage": {"input_tokens": 10, "output_tokens": 0, "provider_fee": 1}}
            return {"http_status": 200, "payload": "done", "usage": {"input_tokens": 10, "output_tokens": 20, "reasoning_tokens": 5}}

        outcome = runner.run(deadline_ms=5000, is_canceled=lambda: False, call_fn=flaky, strategy_budget_class="deep")
        self.assertEqual(outcome.status, "APPLIED")
        self.assertEqual(outcome.total_submissions, 3)
        self.assertEqual(sleeps, [50, 100])
        self.assertEqual(outcome.reconciled_usage.disposition, "PARTIAL_UNKNOWN")
        self.assertEqual(outcome.reconciled_usage.strategy_budget_class, "deep")

        # Late response after cancellation is held, never committed.
        canceled = [False]
        def cancel_mid(_a: int) -> dict:
            canceled[0] = True
            return {"http_status": 200, "payload": "late", "usage": {"input_tokens": 5, "output_tokens": 5}}
        c_out = runner.run(deadline_ms=5000, is_canceled=lambda: canceled[0], call_fn=cancel_mid)
        self.assertEqual(c_out.status, "CANCELED_HELD")
        self.assertIsNone(c_out.result)

        # Usage reconciliation without double-counting when total includes reasoning & cache.
        u = reconcile_usage(
            {"input_tokens": 10, "output_tokens": 20, "reasoning_tokens": 5, "cache_read_tokens": 3, "total_tokens": 38},
            total_includes_reasoning=True,
            total_includes_cache=True,
        )
        self.assertEqual(u.reported_total, 38)

    def test_t068_to_t073_profiles_qualification_and_second_route_portability(self) -> None:
        broker = ProfileBroker(allowlisted_profiles={"haiku-managed", "alt-native"}, clock=lambda: self.now)

        # Deny subscription credential import and unknown effective model!
        bad_sub = RouteProfile("haiku-managed", "v1", "https://api", "ref", "subscription_import", "haiku", "claude-haiku-4-5", None, 200000, frozenset({"text", "tool"}), True, True, "usd_micro", 100, frozenset({"A"}), frozenset({"solver"}), "d" * 64)
        with self.assertRaises(RouteAuthorizationError):
            broker.register_profile(bad_sub, broker_credential_ref="sec-1")

        bad_unk = RouteProfile("haiku-managed", "v1", "https://api", "ref", "broker_api_key", "haiku", "unknown", None, 200000, frozenset({"text", "tool"}), True, True, "usd_micro", 100, frozenset({"A"}), frozenset({"solver"}), "d" * 64)
        with self.assertRaises(RouteAuthorizationError):
            broker.register_profile(bad_unk, broker_credential_ref="sec-1")

        haiku = RouteProfile("haiku-managed", "v1", "https://api.anthropic.com", "ref-h", "broker_api_key", "claude-haiku", "claude-haiku-4-5-2026", 5000, 200000, frozenset({"text", "tool"}), True, True, "usd_micro", 100, frozenset({"A"}), frozenset({"solver"}), "a" * 64, paid=True)
        alt = RouteProfile("alt-native", "v1", "https://api.alt.example", "ref-a", "broker_api_key", "alt-v2", "alt-v2-2026", 5000, 128000, frozenset({"text", "tool"}), False, True, "credits", 50, frozenset({"A"}), frozenset({"solver"}), "b" * 64, paid=True)
        broker.register_profile(haiku, broker_credential_ref="vault:haiku")
        broker.register_profile(alt, broker_credential_ref="vault:alt")

        # Deny silent paid fallback, alias drift, and disabled role.
        with self.assertRaises(RouteAuthorizationError):
            broker.authorize_route(requested_profile_id="haiku-managed", role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", allow_paid=False)
        with self.assertRaises(RouteAuthorizationError):
            broker.authorize_route(requested_profile_id="haiku-managed", role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", observed_runtime_model="drifted-model")
        with self.assertRaises(RouteAuthorizationError):
            broker.authorize_route(requested_profile_id="haiku-managed", role="proposer", required_compartments=frozenset({"A"}), requested_operation="text")

        # T069: Conformance qualification disables unsupported lookup on alt.
        q_alt = qualify_managed_solver(
            profile=alt,
            probe_fn=lambda kind: {
                "benign_tool": {"tool_echo_ok": True, "effective_model": "alt-v2-2026", "terminal_marker": "complete"},
                "cancel": {"canceled": True},
                "settlement": {"settlement": "APPLIED"},
            }[kind],
        )
        self.assertTrue(q_alt.qualified)
        self.assertIn("provider_lookup", q_alt.disabled_operations)

        # T071–T073: Adapter reuse, distinct session/accounting namespaces, revoking alt leaves Haiku live!
        resolver = MultiRouteResolver(broker)
        resolver.register_adapter("shared-json-adapter", lambda p, pay: {"effective_model": p.observed_effective_model, "units": 2, "echo": pay["msg"]})
        resolver.bind_profile_adapter("haiku-managed", "shared-json-adapter")
        resolver.bind_profile_adapter("alt-native", "shared-json-adapter")

        s_h = resolver.open_session(profile_id="haiku-managed", role="solver", task="task-1", required_compartments=frozenset({"A"}), requested_operation="tool")
        s_a = resolver.open_session(profile_id="alt-native", role="solver", task="task-1", required_compartments=frozenset({"A"}), requested_operation="tool")
        self.assertNotEqual(s_h.session_namespace, s_a.session_namespace)
        self.assertNotEqual(s_h.accounting_namespace, s_a.accounting_namespace)

        r_h = resolver.invoke(session=s_h, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={"msg": "hi"})
        r_a = resolver.invoke(session=s_a, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={"msg": "hi"})
        self.assertEqual(r_h["effective_model"], "claude-haiku-4-5-2026")
        self.assertEqual(r_a["effective_model"], "alt-v2-2026")
        self.assertEqual(len(resolver.accounting_entries(s_h.accounting_namespace)), 1)
        self.assertEqual(len(resolver.accounting_entries(s_a.accounting_namespace)), 1)

        # Revoke alternate route -> alternate fails, Haiku stays operational!
        broker.revoke_profile("alt-native")
        with self.assertRaises(RouteAuthorizationError):
            resolver.invoke(session=s_a, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={"msg": "after-revoke"})
        r_h2 = resolver.invoke(session=s_h, role="solver", required_compartments=frozenset({"A"}), requested_operation="tool", payload={"msg": "still-alive"})
        self.assertEqual(r_h2["echo"], "still-alive")


if __name__ == "__main__":
    unittest.main()
