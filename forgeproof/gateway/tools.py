"""Typed scoped tool execution with per-action policy recheck across all grant dimensions (T066: AT-R04)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from forgeproof.authority.leases import LeaseManager
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.core.data_scope import (
    DataLabel,
    ScopedContinuation,
    check_transfer,
    verify_continuation_reuse,
)


class ActionPolicyDeniedError(PermissionError):
    """One or more policy dimensions failed validation before tool dispatch."""


@dataclass(frozen=True)
class ActionGrant:
    audience: str
    workload: str
    route: str
    tenant: str
    task: str
    profile: str
    release: str
    epoch_id: str
    incarnation: int
    lease_id: str
    allowed_tools: frozenset[str]
    target_classification: str
    target_compartments: frozenset[str]
    target_reader: str
    target_purpose: str
    target_destination: str
    live_active_sources: frozenset[str]


@dataclass(frozen=True)
class ToolActionRequest:
    audience: str
    workload: str
    route: str
    task: str
    tool_name: str
    arguments: dict[str, Any]
    data_label: DataLabel
    continuation: ScopedContinuation | None = None


class ScopedToolDispatcher:
    """Rechecks audience, workload, route, task, continuation, data grant, and live fence on every action."""

    def __init__(self, projection: AuthorityProjection, leases: LeaseManager):
        self.projection = projection
        self.leases = leases
        self.dispatch_count = 0

    def execute_action(
        self,
        *,
        grant: ActionGrant,
        request: ToolActionRequest,
        executor_fn: Callable[[ToolActionRequest], Any],
    ) -> Any:
        """Fail closed with zero dispatches if ANY grant dimension or live fence fails."""
        if request.audience != grant.audience:
            raise ActionPolicyDeniedError("audience mismatch")
        if request.workload != grant.workload:
            raise ActionPolicyDeniedError("workload mismatch")
        if request.route != grant.route:
            raise ActionPolicyDeniedError("route mismatch")
        if request.task != grant.task:
            raise ActionPolicyDeniedError("task mismatch")
        if request.tool_name not in grant.allowed_tools:
            raise ActionPolicyDeniedError(f"tool '{request.tool_name}' outside grant")

        # Validate live lease & journal fence.
        try:
            lease = self.leases.validate_lease(grant.lease_id, incarnation=grant.incarnation, connected=True)
            if (
                lease["task"] != grant.task
                or lease["epoch_id"] != grant.epoch_id
                or lease["workload"] != grant.workload
            ):
                raise ActionPolicyDeniedError("lease task, epoch_id, or workload mismatch")
            self.projection.validate_fence(
                incarnation=grant.incarnation,
                epoch_id=grant.epoch_id,
                release=grant.release,
                task=grant.task,
            )
        except ActionPolicyDeniedError:
            raise
        except Exception as exc:
            raise ActionPolicyDeniedError(f"live authority check failed: {exc}") from exc

        # Validate data scope & optional opaque continuation scope.
        try:
            check_transfer(
                request.data_label,
                target_classification=grant.target_classification,
                target_compartments=grant.target_compartments,
                target_reader=grant.target_reader,
                target_purpose=grant.target_purpose,
                target_destination=grant.target_destination,
                live_active_sources=grant.live_active_sources,
            )
            if request.continuation is not None:
                verify_continuation_reuse(
                    request.continuation,
                    tenant=grant.tenant,
                    task=grant.task,
                    profile=grant.profile,
                    route=grant.route,
                    release=grant.release,
                    target_compartments=grant.target_compartments,
                    target_destination=grant.target_destination,
                    target_reader=grant.target_reader,
                    target_purpose=grant.target_purpose,
                    target_classification=grant.target_classification,
                    live_active_sources=grant.live_active_sources,
                )
        except Exception as exc:
            raise ActionPolicyDeniedError(f"data or continuation grant failed: {exc}") from exc

        self.dispatch_count += 1
        return executor_fn(request)
