"""Predeclared confirmation design and journaled consumed-look ledger (T080: AT-F07)."""
from __future__ import annotations

import math
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal


class LookBudgetExhaustedError(RuntimeError):
    """All predeclared confirmation looks have been consumed (including aborted looks)."""


@dataclass(frozen=True)
class ConfirmationDesign:
    design_id: str
    contender_id: str
    incumbent_id: str
    metric_name: str
    minimum_useful_effect: float
    alpha: float
    max_looks: int
    workload_id: str


@dataclass(frozen=True)
class LookOutcome:
    design_id: str
    look_index: int
    max_looks: int
    z_score: float
    critical_z: float
    decision: str  # "REJECT_NULL_CONFIRM_GAIN" | "CONTINUE" | "STOP_NO_GAIN" | "ABORTED"
    consumed_looks: int


def obrien_fleming_critical_z(alpha: float, look_index: int, max_looks: int) -> float:
    """Conservative O'Brien-Fleming-style sequential spending boundary for one-sided alpha."""
    if not (0 < alpha < 0.5) or look_index < 1 or look_index > max_looks:
        raise ValueError("invalid sequential boundary arguments")
    # Normal inverse approximation for common one-sided alphas (e.g. 0.05 -> 1.645, 0.025 -> 1.96).
    # Using exact Acklam-free bisection on erf for arbitrary alpha!
    lo, hi = 0.0, 6.0
    target_cdf = 1.0 - alpha
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        cdf = 0.5 * (1.0 + math.erf(mid / math.sqrt(2.0)))
        if cdf < target_cdf:
            lo = mid
        else:
            hi = mid
    base_z = 0.5 * (lo + hi)
    # Information fraction t = look_index / max_looks -> boundary Z_k = base_z / sqrt(t).
    return base_z / math.sqrt(look_index / max_looks)


class ConfirmationLedger:
    """Journals frozen confirmation designs and consumes each look BEFORE exposing results."""

    def __init__(self, journal: AuthorityJournal):
        self.journal = journal

    def register_design(self, design: ConfirmationDesign, *, operation_key: str) -> None:
        if design.max_looks < 1 or not (0 < design.alpha < 0.5):
            raise ValueError("invalid confirmation design")
        self.journal.append(
            "CONFIRMATION_DESIGN_FROZEN",
            design.design_id,
            operation_key,
            {
                "contender_id": design.contender_id,
                "incumbent_id": design.incumbent_id,
                "metric_name": design.metric_name,
                "minimum_useful_effect_ppm": int(round(design.minimum_useful_effect * 1_000_000)),
                "alpha_ppm": int(round(design.alpha * 1_000_000)),
                "max_looks": design.max_looks,
                "workload_id": design.workload_id,
            },
        )

    def _load_design(self, design_id: str) -> ConfirmationDesign:
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.event_type == "CONFIRMATION_DESIGN_FROZEN" and entry.entity == design_id:
                b = entry.body
                return ConfirmationDesign(
                    design_id=design_id,
                    contender_id=b["contender_id"],
                    incumbent_id=b["incumbent_id"],
                    metric_name=b["metric_name"],
                    minimum_useful_effect=b["minimum_useful_effect_ppm"] / 1_000_000.0,
                    alpha=b["alpha_ppm"] / 1_000_000.0,
                    max_looks=int(b["max_looks"]),
                    workload_id=b["workload_id"],
                )
        raise LookupError(f"unknown confirmation design '{design_id}'")

    def consumed_looks(self, design_id: str) -> int:
        self.journal.verify_continuity()
        return sum(
            1
            for e in self.journal.read_entries()
            if e.event_type == "CONFIRMATION_LOOK_CONSUMED" and e.entity == design_id
        )

    def consume_look(
        self,
        *,
        design_id: str,
        paired_differences: list[float] | None,
        operation_key: str,
        aborted: bool = False,
    ) -> LookOutcome:
        """Charge the look in the authority journal BEFORE computing or exposing results."""
        design = self._load_design(design_id)
        existing_look_idx: int | None = None
        for entry in self.journal.read_entries():
            if (
                entry.event_type == "CONFIRMATION_LOOK_CONSUMED"
                and entry.entity == design_id
                and entry.operation_key == operation_key
            ):
                existing_look_idx = int(entry.body["look_index"])
                break

        if existing_look_idx is not None:
            look_idx = existing_look_idx
            # Re-verify idempotency/conflict via journal.append (identical body succeeds, mutated raises JournalConflictError).
            self.journal.append(
                "CONFIRMATION_LOOK_CONSUMED",
                design_id,
                operation_key,
                {"look_index": look_idx, "aborted": aborted},
            )
        else:
            prior = self.consumed_looks(design_id)
            if prior >= design.max_looks:
                raise LookBudgetExhaustedError(
                    f"design '{design_id}' exhausted all {design.max_looks} looks"
                )
            look_idx = prior + 1

            # Charge look durably FIRST so spent/aborted looks survive restart & continuation.
            self.journal.append(
                "CONFIRMATION_LOOK_CONSUMED",
                design_id,
                operation_key,
                {"look_index": look_idx, "aborted": aborted},
            )
        crit_z = obrien_fleming_critical_z(design.alpha, look_idx, design.max_looks)
        if aborted or not paired_differences or len(paired_differences) < 2:
            return LookOutcome(design_id, look_idx, design.max_looks, 0.0, crit_z, "ABORTED", look_idx)

        n = len(paired_differences)
        mean_diff = sum(paired_differences) / n
        var = sum((x - mean_diff) ** 2 for x in paired_differences) / (n - 1)
        se = math.sqrt(var / n) if var > 0 else 0.0
        # Test H0: improvement <= minimum_useful_effect.
        z = (mean_diff - design.minimum_useful_effect) / se if se > 0 else (
            math.inf if mean_diff > design.minimum_useful_effect else -math.inf
        )
        if z >= crit_z:
            decision = "REJECT_NULL_CONFIRM_GAIN"
        elif look_idx >= design.max_looks:
            decision = "STOP_NO_GAIN"
        else:
            decision = "CONTINUE"
        return LookOutcome(design_id, look_idx, design.max_looks, z, crit_z, decision, look_idx)
