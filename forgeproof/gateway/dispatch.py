"""Claim-once dispatch boundary validating projection and live fence before outbound effects (T063)."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError


class EffectAlreadyClaimedError(RuntimeError):
    """Prepared effect was already claimed or settled; duplicate dispatch is forbidden."""


@dataclass(frozen=True)
class ClaimedEffect:
    effect_key: str
    task: str
    epoch_id: str
    incarnation: int
    budget_pool: str
    amount: int
    fingerprint: str
    dependency_class: str


class GatewayClaimBoundary:
    """Claims journal-prepared effects once at the resource boundary under a live fence and lease."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        leases: LeaseManager,
    ):
        self.journal = journal
        self.projection = projection
        self.leases = leases
        self._lock = threading.Lock()

    def claim_once(
        self,
        *,
        effect_key: str,
        incarnation: int,
        lease_id: str,
        connected: bool = True,
    ) -> ClaimedEffect:
        """Atomically verify live fence + lease and transition PREPARED -> CLAIMED exactly once."""
        with self._lock, self.journal.sequenced():
            self.projection.replay()
            lease = self.leases.validate_lease(lease_id, incarnation=incarnation, connected=connected)
            row = self.projection.conn.execute(
                """SELECT operation_key, task, epoch_id, incarnation, budget_pool, amount,
                          fingerprint, dependency_class, state
                   FROM auth_reservations WHERE operation_key=?""",
                (effect_key,),
            ).fetchone()
            if row is None:
                raise LookupError(f"unknown prepared effect '{effect_key}'")
            (op_key, task, epoch_id, prep_inc, pool, amount, fp, dep_cls, state) = row
            if lease["task"] != task or lease["epoch_id"] != epoch_id:
                raise FenceViolationError(
                    f"lease '{lease_id}' bound to ({lease['task']}, {lease['epoch_id']}) cannot claim ({task}, {epoch_id})"
                )
            self.projection.validate_fence(incarnation=incarnation, epoch_id=epoch_id, task=task)
            if prep_inc != incarnation:
                raise FenceViolationError(
                    f"prepared incarnation {prep_inc} fenced by live incarnation {incarnation}"
                )
            if state != "PREPARED":
                raise EffectAlreadyClaimedError(
                    f"effect '{effect_key}' already in state '{state}'"
                )

            self.journal.append(
                "EFFECT_CLAIMED",
                task,
                f"claim:{effect_key}",
                {"effect_key": effect_key, "lease_id": lease_id, "incarnation": incarnation},
                fence=f"inc:{incarnation}",
                incarnation=incarnation,
            )
            self.projection.replay()
            return ClaimedEffect(
                effect_key=op_key,
                task=task,
                epoch_id=epoch_id,
                incarnation=incarnation,
                budget_pool=pool,
                amount=int(amount),
                fingerprint=fp,
                dependency_class=dep_cls,
            )

    def dispatch_claimed(
        self,
        *,
        effect_key: str,
        incarnation: int,
        lease_id: str,
        send_fn: Callable[[ClaimedEffect], Any],
        before_claim_hook: Callable[[], None] | None = None,
        after_claim_hook: Callable[[ClaimedEffect], None] | None = None,
        after_send_hook: Callable[[Any], None] | None = None,
    ) -> tuple[ClaimedEffect, Any]:
        """Claim once and invoke send_fn; hooks allow deterministic crash injection around every boundary."""
        if before_claim_hook is not None:
            before_claim_hook()
        claimed = self.claim_once(effect_key=effect_key, incarnation=incarnation, lease_id=lease_id)
        if after_claim_hook is not None:
            after_claim_hook(claimed)
        response = send_fn(claimed)
        if after_send_hook is not None:
            after_send_hook(response)
        return claimed, response
