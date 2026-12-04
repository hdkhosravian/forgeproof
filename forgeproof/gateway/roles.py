"""Individually enabled gateway roles: proposer, selector, and diagnostic_test_author (T076: AT-S3)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .profiles import ProfileBroker, RouteAuthorizationError, RouteProfile


class RoleBoundaryError(PermissionError):
    """Role attempted an unauthorized operation, disabled role, or out-of-set selection."""


@dataclass(frozen=True)
class RoleInvocationOutcome:
    role: str
    profile_id: str
    settlement: str
    output: Any
    units_charged: int


class MultiRoleGateway:
    """Enforces independent enablement, bounded operation, and settlement for each search role."""

    def __init__(self, broker: ProfileBroker):
        self.broker = broker
        self.ledger: list[RoleInvocationOutcome] = []

    def _call(self, role: str, profile: RouteProfile, fn: Callable[[], Any]) -> Any:
        """Run one provider call; an exception leaves the paid effect UNKNOWN and charges the full exposure cap."""
        try:
            return fn()
        except Exception:
            self.ledger.append(RoleInvocationOutcome(role, profile.profile_id, "UNKNOWN_EFFECT", None, profile.max_exposure_units))
            raise

    def _bounded_units(self, role: str, profile: RouteProfile, out: Any) -> int:
        """Handler output must be an object whose reported units fit the profile's exposure bound."""
        units = out.get("units", 1) if isinstance(out, dict) else None
        if type(units) is not int or units < 0 or units > profile.max_exposure_units:
            self.ledger.append(RoleInvocationOutcome(role, profile.profile_id, "UNKNOWN_EFFECT", None, profile.max_exposure_units))
            raise RoleBoundaryError(f"{role} output is not an object with units within 0..{profile.max_exposure_units}")
        return units

    def invoke_proposer(
        self,
        *,
        profile_id: str,
        compartments: frozenset[str],
        prompt: str,
        handler: Callable[[str], dict[str, Any]],
    ) -> RoleInvocationOutcome:
        profile = self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="proposer",
            required_compartments=compartments,
            requested_operation="text",
        )
        out = self._call("proposer", profile, lambda: handler(prompt))
        rec = RoleInvocationOutcome("proposer", profile_id, "APPLIED", out, self._bounded_units("proposer", profile, out))
        self.ledger.append(rec)
        return rec

    def invoke_diagnostic_author(
        self,
        *,
        profile_id: str,
        compartments: frozenset[str],
        spec_context: str,
        handler: Callable[[str], dict[str, Any]],
    ) -> RoleInvocationOutcome:
        profile = self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="diagnostic_test_author",
            required_compartments=compartments,
            requested_operation="text",
        )
        out = self._call("diagnostic_test_author", profile, lambda: handler(spec_context))
        units = self._bounded_units("diagnostic_test_author", profile, out)
        # Generated diagnostic tests are strictly tagged T3 diagnostic, never mandatory T1.
        tagged = {**out, "tier": "T3_DIAGNOSTIC"}
        rec = RoleInvocationOutcome("diagnostic_test_author", profile_id, "APPLIED", tagged, units)
        self.ledger.append(rec)
        return rec

    def invoke_selector(
        self,
        *,
        profile_id: str,
        compartments: frozenset[str],
        offered_candidate_ids: tuple[str, ...],
        eligible_candidate_ids: frozenset[str],
        handler: Callable[[tuple[str, ...]], str],
    ) -> RoleInvocationOutcome:
        """Selector may ONLY choose an ID from offered_candidate_ids, and every offer must be gate-eligible (T076)."""
        if not offered_candidate_ids:
            raise RoleBoundaryError("selector requires at least one offered eligible candidate")
        if len(set(offered_candidate_ids)) != len(offered_candidate_ids) or any(
            type(c) is not str or not c for c in offered_candidate_ids
        ):
            raise RoleBoundaryError("offered candidate ids must be unique non-empty strings")
        if not set(offered_candidate_ids) <= set(eligible_candidate_ids):
            raise RoleBoundaryError("selector may be offered only eligible candidates")
        profile = self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="selector",
            required_compartments=compartments,
            requested_operation="text",
        )
        chosen = self._call("selector", profile, lambda: handler(offered_candidate_ids))
        if type(chosen) is not str or chosen not in offered_candidate_ids:
            # The provider call happened and is billed; the out-of-set choice is discarded.
            self.ledger.append(RoleInvocationOutcome("selector", profile_id, "APPLIED", {"rejected_choice": repr(chosen)[:200]}, 1))
            raise RoleBoundaryError(
                f"selector choice '{chosen}' is not in offered candidates {offered_candidate_ids}"
            )
        rec = RoleInvocationOutcome("selector", profile_id, "APPLIED", {"selected": chosen}, 1)
        self.ledger.append(rec)
        return rec
