"""Individually enabled gateway roles: proposer, selector, and diagnostic_test_author (T076: AT-S3)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .profiles import ProfileBroker, RouteAuthorizationError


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

    def invoke_proposer(
        self,
        *,
        profile_id: str,
        compartments: frozenset[str],
        prompt: str,
        handler: Callable[[str], dict[str, Any]],
    ) -> RoleInvocationOutcome:
        self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="proposer",
            required_compartments=compartments,
            requested_operation="text",
        )
        out = handler(prompt)
        rec = RoleInvocationOutcome("proposer", profile_id, "APPLIED", out, int(out.get("units", 1)))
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
        self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="diagnostic_test_author",
            required_compartments=compartments,
            requested_operation="text",
        )
        out = handler(spec_context)
        # Generated diagnostic tests are strictly tagged T3 diagnostic, never mandatory T1.
        tagged = {**out, "tier": "T3_DIAGNOSTIC"}
        rec = RoleInvocationOutcome("diagnostic_test_author", profile_id, "APPLIED", tagged, int(out.get("units", 1)))
        self.ledger.append(rec)
        return rec

    def invoke_selector(
        self,
        *,
        profile_id: str,
        compartments: frozenset[str],
        offered_candidate_ids: tuple[str, ...],
        handler: Callable[[tuple[str, ...]], str],
    ) -> RoleInvocationOutcome:
        """Selector may ONLY choose an ID from offered_candidate_ids; never invent or override gates."""
        if not offered_candidate_ids:
            raise RoleBoundaryError("selector requires at least one offered eligible candidate")
        self.broker.authorize_route(
            requested_profile_id=profile_id,
            role="selector",
            required_compartments=compartments,
            requested_operation="text",
        )
        chosen = handler(offered_candidate_ids)
        if type(chosen) is not str or chosen not in offered_candidate_ids:
            raise RoleBoundaryError(
                f"selector choice '{chosen}' is not in offered candidates {offered_candidate_ids}"
            )
        rec = RoleInvocationOutcome("selector", profile_id, "APPLIED", {"selected": chosen}, 1)
        self.ledger.append(rec)
        return rec
