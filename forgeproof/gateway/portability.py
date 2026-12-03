"""Multi-deployment route portability, adapter reuse conformance, and namespace isolation (T071–T073)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .context import PreflightResult, preflight_native_context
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
        return IsolatedRouteSession(
            profile_id=profile.profile_id,
            session_namespace=f"sess:{profile.profile_id}:{task}",
            accounting_namespace=f"acct:{profile.profile_id}:{role}",
            adapter_name=adapter_name,
            effective_model=profile.observed_effective_model,
        )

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
        # Re-authorize at every call so revoking an alternate profile takes immediate effect.
        profile = self.broker.authorize_route(
            requested_profile_id=session.profile_id,
            role=role,
            required_compartments=required_compartments,
            requested_operation=requested_operation,
        )
        # Fail closed on context shortfall BEFORE invoking any provider adapter.
        pf = context_preflight
        if pf is None and preflight_inputs is not None:
            pf_kwargs = dict(preflight_inputs)
            pf_kwargs.setdefault("context_limit_tokens", profile.context_limit_tokens)
            pf = preflight_native_context(**pf_kwargs)
        if pf is not None:
            if pf.status != "FIT" or pf.total_tokens > profile.context_limit_tokens:
                raise ContextShortfallError(
                    f"context shortfall on '{profile.profile_id}': {pf.total_tokens} > {profile.context_limit_tokens}",
                    preflight=pf,
                )

        adapter = self._adapters[session.adapter_name]
        result = adapter(profile, payload)
        if "effective_model" in result:
            observed_model = str(result["effective_model"] or "")
            if observed_model != profile.observed_effective_model:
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

    def accounting_entries(self, accounting_namespace: str) -> tuple[dict[str, Any], ...]:
        return tuple(self._accounting.get(accounting_namespace, ()))
