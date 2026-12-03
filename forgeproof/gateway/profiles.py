"""Managed route profile broker, alias-drift checks, and solver conformance qualification (T068, T069)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable

from forgeproof.core.canonical import canonical_json


class RouteAuthorizationError(PermissionError):
    """Route profile, credential source, effective model, or fallback choice denied."""


@dataclass(frozen=True)
class RouteProfile:
    profile_id: str
    adapter_version: str
    endpoint: str
    auth_ref: str
    credential_source: str  # "broker_api_key" | "cloud_service_account" (NEVER "subscription_import")
    requested_model: str
    observed_effective_model: str
    alias_expires_at_s: int | None
    context_limit_tokens: int
    supported_modes: frozenset[str]  # subset of {"text", "tool", "stream"}
    supports_lookup: bool
    supports_idempotency: bool
    settlement_unit: str
    max_exposure_units: int
    allowed_compartments: frozenset[str]
    enabled_roles: frozenset[str]
    evidence_digest: str
    paid: bool = True


@dataclass(frozen=True)
class QualificationReport:
    profile_id: str
    role: str
    effective_model: str
    tool_roundtrip_ok: bool
    terminal_marker_ok: bool
    cancellation_ok: bool
    settlement_ok: bool
    disabled_operations: tuple[str, ...]
    evidence_digest: str
    qualified: bool


class ProfileBroker:
    """Registers and authorizes explicit programmable deployments while blocking forbidden fallbacks (T068, AT-H6)."""

    def __init__(self, *, allowlisted_profiles: set[str] | frozenset[str], clock: Callable[[], float]):
        self.allowlisted_profiles = set(allowlisted_profiles)
        self.clock = clock
        self._profiles: dict[str, RouteProfile] = {}
        self._credentials: dict[str, str] = {}  # auth_ref -> opaque broker secret reference
        self._revoked: set[str] = set()

    def register_profile(self, profile: RouteProfile, *, broker_credential_ref: str) -> None:
        if profile.credential_source == "subscription_import":
            raise RouteAuthorizationError("subscription credential import is forbidden")
        if profile.credential_source not in ("broker_api_key", "cloud_service_account", "offline_fake"):
            raise RouteAuthorizationError(f"unsupported credential source '{profile.credential_source}'")
        if not profile.observed_effective_model or profile.observed_effective_model == "unknown":
            raise RouteAuthorizationError("unknown effective model denied")
        if not broker_credential_ref:
            raise RouteAuthorizationError("broker credential reference required")
        self._profiles[profile.profile_id] = profile
        self._credentials[profile.auth_ref] = broker_credential_ref

    def revoke_profile(self, profile_id: str) -> None:
        self._revoked.add(profile_id)

    def authorize_route(
        self,
        *,
        requested_profile_id: str,
        role: str,
        required_compartments: frozenset[str],
        requested_operation: str,
        observed_runtime_model: str | None = None,
        allow_paid: bool = True,
    ) -> RouteProfile:
        """Select strictly the requested allowlisted profile; NEVER silently fall back to another paid route."""
        if requested_profile_id in self._revoked:
            raise RouteAuthorizationError(f"profile '{requested_profile_id}' is revoked")
        if requested_profile_id not in self.allowlisted_profiles:
            raise RouteAuthorizationError(f"profile '{requested_profile_id}' not on explicit allowlist")
        profile = self._profiles.get(requested_profile_id)
        if profile is None:
            raise RouteAuthorizationError(f"profile '{requested_profile_id}' not registered")
        if profile.paid and not allow_paid:
            raise RouteAuthorizationError("silent paid fallback denied")
        if role not in profile.enabled_roles:
            raise RouteAuthorizationError(f"role '{role}' is disabled on profile '{requested_profile_id}'")
        if requested_operation not in profile.supported_modes:
            raise RouteAuthorizationError(
                f"operation '{requested_operation}' disabled on profile '{requested_profile_id}'"
            )
        if not required_compartments.issubset(profile.allowed_compartments):
            raise RouteAuthorizationError("profile lacks required data compartment grant")

        now = self.clock()
        if profile.alias_expires_at_s is not None and now >= profile.alias_expires_at_s:
            raise RouteAuthorizationError("profile alias observation window expired")
        if observed_runtime_model is not None and observed_runtime_model != profile.observed_effective_model:
            raise RouteAuthorizationError(
                f"alias drift detected: observed '{observed_runtime_model}' != qualified '{profile.observed_effective_model}'"
            )
        return profile


def qualify_managed_solver(
    *,
    profile: RouteProfile,
    probe_fn: Callable[[str], dict[str, Any]],
) -> QualificationReport:
    """Qualify a managed solver deployment under bounded cap and disable unsupported operations (T069)."""
    tool_resp = probe_fn("benign_tool")
    cancel_resp = probe_fn("cancel")
    settle_resp = probe_fn("settlement")

    effective = str(tool_resp.get("effective_model", ""))
    tool_ok = bool(tool_resp.get("tool_echo_ok")) and effective == profile.observed_effective_model
    term_ok = tool_resp.get("terminal_marker") == "complete"
    cancel_ok = bool(cancel_resp.get("canceled"))
    settle_ok = settle_resp.get("settlement") in ("APPLIED", "ABSENT", "UNKNOWN_EFFECT")

    disabled: list[str] = []
    if not profile.supports_lookup:
        disabled.append("provider_lookup")
    if not profile.supports_idempotency:
        disabled.append("provider_idempotency")
    if "tool" not in profile.supported_modes:
        disabled.append("tool")

    qualified = tool_ok and term_ok and cancel_ok and settle_ok
    digest = hashlib.sha256(
        canonical_json(
            {
                "profile_id": profile.profile_id,
                "effective_model": effective,
                "tool_ok": tool_ok,
                "term_ok": term_ok,
                "cancel_ok": cancel_ok,
                "settle_ok": settle_ok,
                "disabled": disabled,
            }
        )
    ).hexdigest()
    return QualificationReport(
        profile_id=profile.profile_id,
        role="solver",
        effective_model=effective,
        tool_roundtrip_ok=tool_ok,
        terminal_marker_ok=term_ok,
        cancellation_ok=cancel_ok,
        settlement_ok=settle_ok,
        disabled_operations=tuple(disabled),
        evidence_digest=digest,
        qualified=qualified,
    )
