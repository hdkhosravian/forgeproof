"""Standard and High quality mode feasibility and deterministic ranking (T079: AT-S3)."""
from __future__ import annotations

from dataclasses import dataclass

from .ancestry import CandidateNode, SearchAncestryStore


@dataclass(frozen=True)
class ModeSelectionDecision:
    mode: str  # "standard" | "high"
    status: str  # "SELECTED" | "REASONED_TIE" | "HOLD_INSUFFICIENT_ALTERNATIVES" | "HOLD_NO_ELIGIBLE"
    selected_candidate_id: str | None
    ranked_candidate_ids: tuple[str, ...]
    distinct_verified_count: int
    reason: str


def evaluate_quality_mode(
    *,
    task: str,
    mode: str,
    ancestry: SearchAncestryStore,
    rank_priority: tuple[tuple[str, bool], ...] = (("latency_ms", False), ("complexity", False)),
    min_distinct_for_high: int = 2,
    tie_epsilon: float = 1e-6,
) -> ModeSelectionDecision:
    """Evaluate Standard vs High mode; failed mandatory gates are ALWAYS excluded regardless of metrics.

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

    def sort_key(cand: CandidateNode) -> tuple:
        parts = []
        for metric, higher_better in rank_priority:
            val = float(cand.metrics.get(metric, 0.0))
            parts.append(-val if higher_better else val)
        parts.append(cand.candidate_id)
        return tuple(parts)

    ranked = sorted(eligible, key=sort_key)
    top, second = ranked[0], ranked[1]

    # Check if top two are within tie_epsilon across all declared ranking dimensions -> reasoned tie.
    is_tie = all(
        abs(float(top.metrics.get(m, 0.0)) - float(second.metrics.get(m, 0.0))) <= tie_epsilon
        for m, _ in rank_priority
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
