"""Typed provider settlement (APPLIED, ABSENT, UNKNOWN_EFFECT) and retry gating (T064)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError

VALID_SETTLEMENTS = frozenset({"APPLIED", "ABSENT", "UNKNOWN_EFFECT"})


@dataclass(frozen=True)
class SettlementRecord:
    effect_key: str
    settlement: str
    provider_id: str
    capacity_released: bool
    retry_permitted: bool
    reason: str


class SettlementManager:
    """Reconciles ambiguous outbound effects and enforces conservative retry/capacity rules (AT-N02, AT-R05)."""

    def __init__(self, journal: AuthorityJournal, projection: AuthorityProjection):
        self.journal = journal
        self.projection = projection

    def settle(
        self,
        *,
        effect_key: str,
        task: str,
        settlement: str,
        provider_id: str = "",
        reason: str = "",
        operation_key: str | None = None,
        epoch_id: str | None = None,
        incarnation: int | None = None,
        live_incarnation: int | None = None,
    ) -> SettlementRecord:
        if settlement not in VALID_SETTLEMENTS:
            raise ValueError(f"invalid settlement disposition '{settlement}'")
        if settlement == "APPLIED" and not provider_id:
            raise ValueError("APPLIED settlement requires observed provider_id")
        if type(effect_key) is not str or not effect_key or type(task) is not str or not task:
            raise ValueError("effect_key and task are required")
        # Proven ABSENT releases reserved capacity, so only a caller that names the live fence may do it.
        if settlement == "ABSENT" and (type(live_incarnation) is not int or isinstance(live_incarnation, bool)):
            raise FenceViolationError("ABSENT settlement releases capacity and requires the live incarnation fence")

        with self.journal.sequenced():
            self.projection.replay()
            if live_incarnation is not None:
                self.projection.validate_fence(incarnation=live_incarnation, task=task)
            row = self.projection.conn.execute(
                "SELECT task, epoch_id, incarnation, state, provider_id FROM auth_reservations WHERE operation_key=?",
                (effect_key,),
            ).fetchone()
            if row is None:
                raise ValueError(f"cannot settle unknown effect_key '{effect_key}'")
            bound_task, bound_epoch_id, bound_incarnation, current_state, current_provider_id = row
            if bound_task != task:
                raise FenceViolationError(
                    f"effect_key '{effect_key}' belongs to task '{bound_task}', not '{task}'"
                )
            if epoch_id is not None and bound_epoch_id != epoch_id:
                raise FenceViolationError(
                    f"effect_key '{effect_key}' belongs to epoch '{bound_epoch_id}', not '{epoch_id}'"
                )
            if incarnation is not None and int(bound_incarnation) != incarnation:
                raise FenceViolationError(
                    f"effect_key '{effect_key}' belongs to incarnation {bound_incarnation}, not {incarnation}"
                )
            if current_state in ("APPLIED", "ABSENT") and settlement != current_state:
                raise ValueError(
                    f"cannot reverse terminal settlement '{current_state}' to '{settlement}' for '{effect_key}'"
                )

            if current_state == "APPLIED" and current_provider_id and provider_id != current_provider_id:
                raise ValueError(
                    f"effect '{effect_key}' is already APPLIED under a different provider id"
                )

            op_key = operation_key or f"settle:{effect_key}:{settlement}"
            self.journal.append(
                "EFFECT_SETTLED",
                bound_task,
                op_key,
                {
                    "effect_key": effect_key,
                    "epoch_id": bound_epoch_id,
                    "settlement": settlement,
                    "provider_id": provider_id,
                    "reason": reason,
                },
            )
            self.projection.replay()
            # Only proven ABSENT releases reserved exposure; APPLIED and UNKNOWN_EFFECT keep exposure held.
            return SettlementRecord(
                effect_key=effect_key,
                settlement=settlement,
                provider_id=provider_id,
                capacity_released=(settlement == "ABSENT"),
                retry_permitted=(settlement == "ABSENT"),
                reason=reason,
            )

    def reconcile_lost_ack(
        self,
        *,
        effect_key: str,
        task: str,
        supports_lookup: bool,
        lookup_fn: Callable[[str], tuple[str, str]] | None = None,
        provider_idempotency_active: bool = False,
        live_incarnation: int | None = None,
    ) -> SettlementRecord:
        """Query provider for a lost ACK when supported; hold UNKNOWN_EFFECT when inconclusive.

        A proven-absent answer only releases capacity when the caller names the live fence; without it the effect stays held.
        """
        self.projection.replay()
        prior = self.projection.conn.execute(
            "SELECT state, provider_id FROM auth_reservations WHERE operation_key=? AND task=?",
            (effect_key, task),
        ).fetchone()
        if prior is not None and prior[0] in ("APPLIED", "ABSENT"):
            # Terminal proof already journaled: a repeated reconcile must not query the provider or downgrade it.
            return SettlementRecord(
                effect_key=effect_key,
                settlement=prior[0],
                provider_id=prior[1],
                capacity_released=(prior[0] == "ABSENT"),
                retry_permitted=(prior[0] == "ABSENT"),
                reason="already_settled",
            )
        if supports_lookup and lookup_fn is not None:
            try:
                status, provider_id = lookup_fn(effect_key)
            except Exception as exc:
                return self.settle(
                    effect_key=effect_key,
                    task=task,
                    settlement="UNKNOWN_EFFECT",
                    reason=f"lookup failed: {exc}",
                )
            if status == "APPLIED" and not provider_id:
                # An APPLIED answer without an observed provider id is not proof; hold instead of failing mid-reconcile.
                return self.settle(
                    effect_key=effect_key,
                    task=task,
                    settlement="UNKNOWN_EFFECT",
                    reason="lookup reported APPLIED without provider_id",
                )
            if status == "APPLIED":
                return self.settle(
                    effect_key=effect_key,
                    task=task,
                    settlement="APPLIED",
                    provider_id=provider_id,
                    reason="reconciled_applied",
                )
            if status == "ABSENT" and live_incarnation is None:
                return self.settle(
                    effect_key=effect_key,
                    task=task,
                    settlement="UNKNOWN_EFFECT",
                    reason="lookup reported ABSENT but no live fence was supplied",
                )
            if status == "ABSENT":
                return self.settle(
                    effect_key=effect_key,
                    task=task,
                    settlement="ABSENT",
                    provider_id="",
                    reason="reconciled_absent",
                    live_incarnation=live_incarnation,
                )
        rec = self.settle(
            effect_key=effect_key,
            task=task,
            settlement="UNKNOWN_EFFECT",
            reason="inconclusive_or_lookup_unsupported",
        )
        if provider_idempotency_active:
            return SettlementRecord(
                effect_key=rec.effect_key,
                settlement=rec.settlement,
                provider_id=rec.provider_id,
                capacity_released=False,
                retry_permitted=True,
                reason="unknown_but_destination_idempotency_active",
            )
        return rec

    def can_retry(self, effect_key: str, *, provider_idempotency_active: bool = False) -> bool:
        """Retry allowed ONLY on proven ABSENT or active destination-side idempotency."""
        self.projection.replay()
        row = self.projection.conn.execute(
            "SELECT state FROM auth_reservations WHERE operation_key=?", (effect_key,)
        ).fetchone()
        if row is None:
            return False
        state = row[0]
        if state == "ABSENT":
            return True
        if state in ("CLAIMED", "UNKNOWN_EFFECT") and provider_idempotency_active:
            return True
        return False
