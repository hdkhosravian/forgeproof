"""Frozen promotion/final protocol, confirmation-set retirement, and small-sample claim guard (T090: AT-L3, AT-H4)."""
from __future__ import annotations

from dataclasses import dataclass


class ProtocolViolationError(PermissionError):
    """Attempted reuse of retired confirmation set or unsupported global statistical claim."""


@dataclass(frozen=True)
class FrozenPromotionProtocol:
    protocol_id: str
    confirmation_set_id: str
    frozen_finalist_id: str
    min_families_for_global_claim: int
    min_useful_improvement: float


@dataclass(frozen=True)
class PromotionOutcome:
    protocol_id: str
    confirmation_set_id: str
    status: str  # "PROMOTED_GLOBAL" | "PROVISIONAL_SCOPED_ONLY" | "FAILED_FINAL_RETIRED"
    confirmation_set_retired: bool
    global_claim_allowed: bool
    reason: str


class PromotionProtocolManager:
    """Enforces confirmation-set retirement after informative failed finals and prevents global overclaiming."""

    def __init__(self) -> None:
        self._retired_sets: set[str] = set()

    def is_retired(self, confirmation_set_id: str) -> bool:
        return confirmation_set_id in self._retired_sets

    def evaluate_final(
        self,
        protocol: FrozenPromotionProtocol,
        *,
        observed_family_count: int,
        observed_improvement: float,
        ci95_lower: float,
        informs_redesign_on_failure: bool = True,
        leakage_detected: bool = False,
    ) -> PromotionOutcome:
        if protocol.confirmation_set_id in self._retired_sets:
            raise ProtocolViolationError(
                f"confirmation set '{protocol.confirmation_set_id}' is retired; fresh confirmation data required"
            )
        if leakage_detected:
            self._retired_sets.add(protocol.confirmation_set_id)
            raise ProtocolViolationError(
                f"holdout leakage contaminated '{protocol.confirmation_set_id}'; blocked and retired"
            )

        # Failed final: if it informs redesign, retire the confirmation set immediately!
        if observed_improvement < protocol.min_useful_improvement or ci95_lower <= 0.0:
            if informs_redesign_on_failure:
                self._retired_sets.add(protocol.confirmation_set_id)
            return PromotionOutcome(
                protocol_id=protocol.protocol_id,
                confirmation_set_id=protocol.confirmation_set_id,
                status="FAILED_FINAL_RETIRED" if informs_redesign_on_failure else "FAILED_FINAL",
                confirmation_set_retired=informs_redesign_on_failure,
                global_claim_allowed=False,
                reason="failed_minimum_useful_improvement_or_uncertainty_crossed_zero",
            )

        # Positive gross gain on small sample NEVER supports a global statistical claim!
        if observed_family_count < protocol.min_families_for_global_claim:
            return PromotionOutcome(
                protocol_id=protocol.protocol_id,
                confirmation_set_id=protocol.confirmation_set_id,
                status="PROVISIONAL_SCOPED_ONLY",
                confirmation_set_retired=False,
                global_claim_allowed=False,
                reason=(
                    f"small sample ({observed_family_count} < {protocol.min_families_for_global_claim} families): "
                    "only reviewed provisional scoped rollout allowed, never a global claim"
                ),
            )

        return PromotionOutcome(
            protocol_id=protocol.protocol_id,
            confirmation_set_id=protocol.confirmation_set_id,
            status="PROMOTED_GLOBAL",
            confirmation_set_retired=False,
            global_claim_allowed=True,
            reason="passed_frozen_confirmation_within_scope",
        )
