"""Extreme quality mode: challenge waves, applicable axes, powered saturation, and shortfall (T081: AT-R06, AT-F07)."""
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ChallengeWave:
    wave_id: str
    axis: str
    target_incumbent_id: str
    novel: bool
    powered: bool
    statistical_power: float
    material_improvement_confirmed: bool
    new_incumbent_id: str | None = None
    infrastructure_failure: bool = False


@dataclass(frozen=True)
class ExtremeModeDecision:
    status: str  # "EXTREME_SATURATED" | "EXTREME_PENDING" (unmet, epoch still open) | "QUALITY_SHORTFALL" (limit reached, unmet)
    incumbent_id: str
    covered_axes: tuple[str, ...]
    missing_axes: tuple[str, ...]
    powered_no_gain_waves_for_incumbent: int
    residual_risk_accepted: bool
    reason: str


def evaluate_extreme_mode(
    *,
    initial_incumbent_id: str,
    applicable_axes: tuple[str, ...],
    waves: list[ChallengeWave],
    required_powered_no_gain_waves: int = 2,
    min_statistical_power: float = 0.80,
    residual_risk_reviewer_approved: bool = False,
    expired: bool = False,
    residual_risk_reviewer_id: str | None = None,
    candidate_author_ids: frozenset[str] = frozenset(),
) -> ExtremeModeDecision:
    """Enforce extreme mode challenge, axis coverage, wave_id deduplication, saturation reset on incumbent change, and shortfall.

    - Duplicate wave_id entries add ZERO saturation credit.
    - Repeated (non-novel), underpowered, non-finite-power, or infrastructure-failed waves add ZERO saturation credit.
    - When a wave confirms a material improvement and changes the incumbent, prior saturation credit resets to 0.
    - Waves on non-applicable axes, or claiming an improvement without naming a new incumbent, add ZERO credit.
    - Unmet criteria while the epoch is open (``expired`` False) stay EXTREME_PENDING; ``expired`` (deadline, spend or
      stagnation limit reached) with any unmet criterion emits explicit QUALITY_SHORTFALL.
    - If ``residual_risk_reviewer_id`` is given it must not be one of ``candidate_author_ids`` (independent decision).
    """
    current_incumbent = initial_incumbent_id
    retired_incumbents: set[str] = set()
    seen_wave_ids: set[str] = set()
    covered_for_incumbent: set[str] = set()
    powered_no_gain = 0

    for wave in waves:
        if not wave.wave_id or wave.wave_id in seen_wave_ids:
            # Duplicate or unnamed wave_id replay adds ZERO saturation credit.
            continue
        seen_wave_ids.add(wave.wave_id)
        if wave.infrastructure_failure:
            continue
        if wave.target_incumbent_id != current_incumbent:
            # Wave targeted an older or mismatched incumbent; cannot credit current incumbent.
            continue
        if wave.material_improvement_confirmed and wave.new_incumbent_id:
            if wave.new_incumbent_id == current_incumbent or wave.new_incumbent_id in retired_incumbents:
                # Reject cycling back to current or previously retired incumbent.
                continue
            # Incumbent changed -> reset saturation credit and axis coverage for new incumbent!
            retired_incumbents.add(current_incumbent)
            current_incumbent = wave.new_incumbent_id
            covered_for_incumbent = set()
            powered_no_gain = 0
            continue
        if wave.material_improvement_confirmed or wave.axis not in applicable_axes:
            # An improvement claim with no new incumbent is unresolved, not a "no gain" result; off-axis waves are not evidence.
            continue
        if (
            not wave.novel
            or not wave.powered
            or type(wave.statistical_power) not in (int, float)
            or not math.isfinite(float(wave.statistical_power))
            or float(wave.statistical_power) < min_statistical_power
        ):
            # Repeated, underpowered, or non-finite wave adds ZERO saturation credit.
            continue
        covered_for_incumbent.add(wave.axis)
        powered_no_gain += 1

    missing_axes = tuple(ax for ax in applicable_axes if ax not in covered_for_incumbent)
    unmet: list[str] = []
    if missing_axes:
        unmet.append(f"uncovered_axes:{','.join(missing_axes)}")
    if powered_no_gain < required_powered_no_gain_waves:
        unmet.append(
            f"insufficient_powered_no_gain_waves:{powered_no_gain}/{required_powered_no_gain_waves}"
        )
    if not residual_risk_reviewer_approved:
        unmet.append("missing_independent_residual_risk_decision")
    elif residual_risk_reviewer_id is not None and residual_risk_reviewer_id in candidate_author_ids:
        unmet.append("residual_risk_reviewer_not_independent")

    if unmet:
        prefix = "expired_with_unmet_criteria" if expired else "unmet_extreme_criteria"
        return ExtremeModeDecision(
            status="QUALITY_SHORTFALL" if expired else "EXTREME_PENDING",
            incumbent_id=current_incumbent,
            covered_axes=tuple(sorted(covered_for_incumbent)),
            missing_axes=missing_axes,
            powered_no_gain_waves_for_incumbent=powered_no_gain,
            residual_risk_accepted=residual_risk_reviewer_approved
            and not (residual_risk_reviewer_id is not None and residual_risk_reviewer_id in candidate_author_ids),
            reason=f"{prefix}: {'; '.join(unmet)}",
        )

    return ExtremeModeDecision(
        status="EXTREME_SATURATED",
        incumbent_id=current_incumbent,
        covered_axes=tuple(sorted(covered_for_incumbent)),
        missing_axes=(),
        powered_no_gain_waves_for_incumbent=powered_no_gain,
        residual_risk_accepted=True,
        reason="all_axes_covered_powered_saturation_and_residual_risk_approved",
    )
