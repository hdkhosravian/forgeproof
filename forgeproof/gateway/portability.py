"""Multi-deployment route portability, adapter reuse conformance, and namespace isolation (T071–T073)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from .context import PreflightResult, default_token_estimator, preflight_native_context
from .profiles import ProfileBroker, RouteAuthorizationError, RouteProfile


class ContextShortfallError(RouteAuthorizationError):
    """Raised when native context preflight fails closed with CONTEXT_SHORTFALL before provider dispatch."""

    def __init__(self, message: str, *, preflight: PreflightResult):
        super().__init__(message)
        self.preflight = preflight


@dataclass(frozen=True)
class IsolatedRouteSession:
    profile_id: str
    session_namespace: str
    accounting_namespace: str
    adapter_name: str
    effective_model: str


class MultiRouteResolver:
    """Resolves independent deployments by config with isolated session/accounting namespaces and safe revocation."""

    def __init__(self, broker: ProfileBroker):
        self.broker = broker
        self._adapters: dict[str, Callable[[RouteProfile, dict[str, Any]], dict[str, Any]]] = {}
        self._profile_adapter: dict[str, str] = {}
        self._accounting: dict[str, list[dict[str, Any]]] = {}
        self._held: dict[str, list[dict[str, Any]]] = {}
        self._sessions: set[IsolatedRouteSession] = set()

    def register_adapter(
        self,
        adapter_name: str,
        adapter_fn: Callable[[RouteProfile, dict[str, Any]], dict[str, Any]],
    ) -> None:
        if not adapter_name or not callable(adapter_fn):
            raise ValueError("invalid adapter")
        self._adapters[adapter_name] = adapter_fn

    def bind_profile_adapter(self, profile_id: str, adapter_name: str) -> None:
        if adapter_name not in self._adapters:
            raise RouteAuthorizationError(f"unknown adapter '{adapter_name}'")
        self._profile_adapter[profile_id] = adapter_name

    def open_session(
        self,
        *,
        profile_id: str,
        role: str,
        task: str,
        required_compartments: frozenset[str],
        requested_operation: str,
        observed_runtime_model: str | None = None,
    ) -> IsolatedRouteSession:
        profile = self.broker.authorize_route(
            requested_profile_id=profile_id,
            role=role,
            required_compartments=required_compartments,
            requested_operation=requested_operation,
            observed_runtime_model=observed_runtime_model,
        )
        adapter_name = self._profile_adapter.get(profile_id)
        if adapter_name is None:
            raise RouteAuthorizationError(f"no qualified adapter bound to '{profile_id}'")
        pid = profile.profile_id
        # Length-prefixed so ids containing ':' can never collide across profiles.
        session = IsolatedRouteSession(
            profile_id=pid,
            session_namespace=f"sess:{len(pid)}:{pid}:{len(task)}:{task}",
            accounting_namespace=f"acct:{len(pid)}:{pid}:{role}",
            adapter_name=adapter_name,
            effective_model=profile.observed_effective_model,
        )
        self._sessions.add(session)
        return session

    def open_session_for_context(
        self,
        *,
        candidate_profile_ids: tuple[str, ...] | list[str],
        role: str,
        task: str,
        required_compartments: frozenset[str],
        requested_operation: str,
        preflight_inputs: dict[str, Any],
    ) -> tuple[IsolatedRouteSession, PreflightResult]:
        """Open the first configured candidate that passes the full grant check AND fits the native context (AT-F13).

        A larger route is only ever a configured, individually authorized candidate; a candidate that fails the
        data-grant, role, operation or alias checks is skipped, never used as an implicit fallback.
        """
        first_shortfall: PreflightResult | None = None
        for pid in candidate_profile_ids:
            try:
                profile = self.broker.authorize_route(
                    requested_profile_id=pid,
                    role=role,
                    required_compartments=required_compartments,
                    requested_operation=requested_operation,
                )
            except RouteAuthorizationError:
                continue
            pf = preflight_native_context(**{**preflight_inputs, "context_limit_tokens": profile.context_limit_tokens})
            if pf.status == "FIT" and pf.total_tokens <= profile.context_limit_tokens:
                return (
                    self.open_session(
                        profile_id=pid,
                        role=role,
                        task=task,
                        required_compartments=required_compartments,
                        requested_operation=requested_operation,
                    ),
                    pf,
                )
            first_shortfall = first_shortfall or pf
        if first_shortfall is not None:
            raise ContextShortfallError("no authorized route fits the mandatory context", preflight=first_shortfall)
        raise RouteAuthorizationError("no candidate route is authorized for this role, operation and data grant")

    def invoke(
        self,
        *,
        session: IsolatedRouteSession,
        role: str,
        required_compartments: frozenset[str],
        requested_operation: str,
        payload: dict[str, Any],
        context_preflight: PreflightResult | None = None,
        preflight_inputs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Sessions are issued only by open_session; a forged or stale-bound session must not pick its own adapter/ledger.
        if session not in self._sessions or self._profile_adapter.get(session.profile_id) != session.adapter_name:
            raise RouteAuthorizationError(f"unknown or stale session for '{session.profile_id}'")
        # Re-authorize at every call so revoking an alternate profile takes immediate effect.
        profile = self.broker.authorize_route(
            requested_profile_id=session.profile_id,
            role=role,
            required_compartments=required_compartments,
            requested_operation=requested_operation,
        )
        # Fail closed on context shortfall BEFORE invoking any provider adapter. A caller-supplied preflight is not
        # bound to this payload, so it can only add a shortfall; the payload actually sent is always measured here.
        pf = context_preflight
        if pf is None and preflight_inputs is not None:
            pf_kwargs = dict(preflight_inputs)
            pf_kwargs.setdefault("context_limit_tokens", profile.context_limit_tokens)
            pf = preflight_native_context(**pf_kwargs)
        if pf is not None and (pf.status != "FIT" or pf.total_tokens > profile.context_limit_tokens):
            raise ContextShortfallError(
                f"context shortfall on '{profile.profile_id}': {pf.total_tokens} > {profile.context_limit_tokens}",
                preflight=pf,
            )
        # Coarse, conservative estimate of the exact payload.
        approx = default_token_estimator(json.dumps(payload, sort_keys=True, default=str))
        if approx >= profile.context_limit_tokens:
            raise ContextShortfallError(
                f"payload does not fit '{profile.profile_id}': ~{approx} >= {profile.context_limit_tokens}",
                preflight=PreflightResult("CONTEXT_SHORTFALL", approx, profile.context_limit_tokens, 0, (), (), (), (), None),
            )

        adapter = self._adapters[session.adapter_name]
        try:
            result = adapter(profile, payload)
        except Exception as exc:
            # A typed provider failure may follow a real charge: keep it as held exposure, not as silence.
            settlement = getattr(exc, "disposition", None) or getattr(exc, "settlement", None)
            if settlement is not None:
                self._hold(session, profile, settlement, getattr(exc, "usage", None), type(exc).__name__)
            raise
        if "effective_model" in result:
            observed_model = str(result["effective_model"] or "")
            if observed_model != profile.observed_effective_model:
                self._hold(
                    session, profile, "APPLIED" if result.get("provider_request_id") else "UNKNOWN_EFFECT",
                    result.get("usage"), "runtime_model_drift",
                )
                raise RouteAuthorizationError(
                    f"runtime model drift on '{profile.profile_id}': observed '{observed_model}' != qualified '{profile.observed_effective_model}'"
                )
        else:
            observed_model = profile.observed_effective_model

        units = result.get("units")
        usage_disposition = result.get("usage_disposition")
        if usage_disposition is None:
            usage_disposition = "MEASURED" if (type(units) is int and units >= 0) else "UNKNOWN"
        self._accounting.setdefault(session.accounting_namespace, []).append(
            {
                "profile_id": profile.profile_id,
                "session": session.session_namespace,
                "effective_model": observed_model,
                "units": units,
                "usage_disposition": usage_disposition,
                "usage": result.get("usage"),
            }
        )
        return result

    def _hold(self, session: IsolatedRouteSession, profile: RouteProfile, settlement: str, usage: Any, reason: str) -> None:
        self._held.setdefault(session.accounting_namespace, []).append(
            {
                "profile_id": profile.profile_id,
                "session": session.session_namespace,
                "settlement": settlement,
                "usage": usage,
                "usage_disposition": "UNKNOWN",
                "reason": reason,
            }
        )

    def held_entries(self, accounting_namespace: str) -> tuple[dict[str, Any], ...]:
        """Failed or drifted calls that may still have been charged; never counted as measured usage."""
        return tuple(self._held.get(accounting_namespace, ()))

    def accounting_entries(self, accounting_namespace: str) -> tuple[dict[str, Any], ...]:
        return tuple(self._accounting.get(accounting_namespace, ()))
