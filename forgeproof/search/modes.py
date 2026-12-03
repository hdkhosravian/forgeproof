"""Standard and High quality mode feasibility and deterministic ranking (T079: AT-S3)."""
from __future__ import annotations

import math
from dataclasses import dataclass

from .ancestry import CandidateNode, SearchAncestryStore


@dataclass(frozen=True)
class ModeSelectionDecision:
    mode: str  # "standard" | "high"
    status: str  # "SELECTED" | "REASONED_TIE" | "HOLD_INSUFFICIENT_ALTERNATIVES" | "HOLD_NO_ELIGIBLE" | "HOLD_MISSING_METRICS"
    selected_candidate_id: str | None
    ranked_candidate_ids: tuple[str, ...]
    distinct_verified_count: int
    reason: str


def _valid_metric_value(metrics: dict, name: str) -> tuple[bool, float | None]:
    """Return (is_valid, value_or_None). Non-numeric or non-finite values return (False, None)."""
    if name not in metrics:
        return True, None
    raw = metrics[name]
    if type(raw) not in (int, float) or not math.isfinite(float(raw)):
        return False, None
    return True, float(raw)


def evaluate_quality_mode(
    *,
    task: str,
    mode: str,
    ancestry: SearchAncestryStore,
    rank_priority: tuple[tuple[str, bool], ...] = (("latency_ms", False), ("complexity", False)),
    min_distinct_for_high: int = 2,
    tie_epsilon: float = 1e-6,
    strict_metrics: bool = False,
) -> ModeSelectionDecision:
    """Evaluate Standard vs High mode; failed mandatory gates and non-finite/missing ranking metrics never win.

    ``rank_priority`` is a tuple of ``(metric_name, higher_is_better)`` in deterministic priority order.
    """
    if mode not in ("standard", "high"):
        raise ValueError(f"unsupported quality mode '{mode}'")

    eligible = [c for c in ancestry.list_candidates(task) if c.eligible and c.mandatory_passed]
    if not eligible:
        return ModeSelectionDecision(mode, "HOLD_NO_ELIGIBLE", None, (), 0, "no verified eligible candidates")

    distinct = ancestry.count_distinct_eligible_approaches(task)
    if mode == "standard":
        incumbent = ancestry.get_incumbent(task) or eligible[0]
        return ModeSelectionDecision(
            mode="standard",
            status="SELECTED",
            selected_candidate_id=incumbent.candidate_id,
            ranked_candidate_ids=(incumbent.candidate_id,),
            distinct_verified_count=distinct,
            reason="standard_first_eligible_pass",
        )

    if distinct < min_distinct_for_high:
        return ModeSelectionDecision(
            mode="high",
            status="HOLD_INSUFFICIENT_ALTERNATIVES",
            selected_candidate_id=None,
            ranked_candidate_ids=tuple(c.candidate_id for c in eligible),
            distinct_verified_count=distinct,
            reason=f"high mode requires {min_distinct_for_high} distinct verified approaches, found {distinct}",
        )

    # Validate finite metrics across all rank_priority dimensions; reject non-finite values immediately.
    active_metrics: list[tuple[str, bool]] = []
    for m, higher_better in rank_priority:
        seen_present = False
        for c in eligible:
            ok, val = _valid_metric_value(c.metrics, m)
            if not ok:
                return ModeSelectionDecision(
                    mode="high",
                    status="HOLD_MISSING_METRICS",
                    selected_candidate_id=None,
                    ranked_candidate_ids=tuple(x.candidate_id for x in eligible),
                    distinct_verified_count=distinct,
                    reason=f"candidate '{c.candidate_id}' has non-finite or invalid metric '{m}'",
                )
            if val is not None:
                seen_present = True
        if strict_metrics:
            active_metrics.append((m, higher_better))
        elif seen_present:
            active_metrics.append((m, higher_better))

    if not active_metrics:
        return ModeSelectionDecision(
            mode="high",
            status="HOLD_MISSING_METRICS",
            selected_candidate_id=None,
            ranked_candidate_ids=tuple(c.candidate_id for c in eligible),
            distinct_verified_count=distinct,
            reason="no required ranking metrics measured on eligible candidates",
        )

    # If any eligible candidate is missing an active measured metric, hold rather than substituting 0.0!
    for c in eligible:
        for m, _ in active_metrics:
            if m not in c.metrics:
                return ModeSelectionDecision(
                    mode="high",
                    status="HOLD_MISSING_METRICS",
                    selected_candidate_id=None,
                    ranked_candidate_ids=tuple(x.candidate_id for x in eligible),
                    distinct_verified_count=distinct,
                    reason=f"candidate '{c.candidate_id}' missing required ranking metric '{m}'",
                )

    def sort_key(cand: CandidateNode) -> tuple:
        parts = []
        for metric, higher_better in active_metrics:
            val = float(cand.metrics[metric])
            parts.append(-val if higher_better else val)
        parts.append(cand.candidate_id)
        return tuple(parts)

    ranked = sorted(eligible, key=sort_key)
    top, second = ranked[0], ranked[1]

    # Check if top two are within tie_epsilon across all active ranking dimensions -> reasoned tie.
    is_tie = all(
        abs(float(top.metrics[m]) - float(second.metrics[m])) <= tie_epsilon
        for m, _ in active_metrics
    )
    if is_tie:
        return ModeSelectionDecision(
            mode="high",
            status="REASONED_TIE",
            selected_candidate_id=None,
            ranked_candidate_ids=tuple(c.candidate_id for c in ranked),
            distinct_verified_count=distinct,
            reason="top verified alternatives tied within measurement uncertainty; tradeoff review required",
        )

    return ModeSelectionDecision(
        mode="high",
        status="SELECTED",
        selected_candidate_id=top.candidate_id,
        ranked_candidate_ids=tuple(c.candidate_id for c in ranked),
        distinct_verified_count=distinct,
        reason="deterministic_priority_winner",
    )
