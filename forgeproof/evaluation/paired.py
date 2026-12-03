"""Prospective paired evaluation across frozen incumbent, refined, and library-off arms (T093: AT-H3/H4/L1/L2)."""
from __future__ import annotations

from dataclasses import dataclass

REVIEW_OUTCOMES = frozenset({"ACCEPTED", "REJECTED", "MERGED_THEN_REVERTED", "CENSORED_UNOBSERVED"})


@dataclass(frozen=True)
class PairedArmObservation:
    task_id: str
    family_id: str
    stratum: str
    in_distribution: bool
    arm: str  # "incumbent" | "refined" | "library_off"
    tests_passed: bool
    review_outcome: str  # strictly one of REVIEW_OUTCOMES; NO imputation of CENSORED_UNOBSERVED
    skill_used: bool
    skill_misused: bool
    resource_cost: float


@dataclass(frozen=True)
class PairedPromotionAssessment:
    tested_scope: tuple[str, ...]
    incumbent_pass_rate: float
    refined_pass_rate: float
    library_off_pass_rate: float
    experience_gain_over_library_off: float
    regressions_on_incumbent_passes: int
    skill_use_count: int
    skill_misuse_count: int
    censored_review_count: int
    reverted_count: int
    ood_policy_used: str
    promote_within_tested_scope: bool
    reason: str


def evaluate_paired_arms(
    observations: list[PairedArmObservation],
    *,
    tested_scope: tuple[str, ...],
    min_gain_over_incumbent: float = 0.05,
    min_gain_over_library_off: float = 0.02,
    max_allowed_regressions: int = 0,
) -> PairedPromotionAssessment:
    """Compare frozen incumbent, refined, and matched library-off arms without imputing censored review outcomes."""
    for obs in observations:
        if obs.review_outcome not in REVIEW_OUTCOMES:
            raise ValueError(f"invalid review outcome '{obs.review_outcome}'")

    in_dist = [o for o in observations if o.in_distribution]
    ood_exists = any(not o.in_distribution for o in observations)
    ood_policy = "safe_incumbent_default" if ood_exists else "none_observed"

    by_arm: dict[str, dict[str, PairedArmObservation]] = {"incumbent": {}, "refined": {}, "library_off": {}}
    for o in in_dist:
        if o.arm in by_arm:
            by_arm[o.arm][o.task_id] = o

    common_tasks = sorted(set(by_arm["incumbent"]) & set(by_arm["refined"]) & set(by_arm["library_off"]))
    if not common_tasks:
        raise ValueError("matched paired tasks across incumbent, refined, and library_off required")

    def pass_rate(arm: str) -> float:
        return sum(1.0 for t in common_tasks if by_arm[arm][t].tests_passed) / len(common_tasks)

    inc_rate = pass_rate("incumbent")
    ref_rate = pass_rate("refined")
    lib_off_rate = pass_rate("library_off")
    exp_gain = ref_rate - lib_off_rate

    regressions = sum(
        1
        for t in common_tasks
        if by_arm["incumbent"][t].tests_passed and not by_arm["refined"][t].tests_passed
    )
    skill_use = sum(1 for t in common_tasks if by_arm["refined"][t].skill_used)
    skill_misuse = sum(1 for t in common_tasks if by_arm["refined"][t].skill_misused)
    censored = sum(1 for o in observations if o.review_outcome == "CENSORED_UNOBSERVED")
    reverted = sum(1 for o in observations if o.review_outcome == "MERGED_THEN_REVERTED")

    # Never credit accumulated experience unless refined beats BOTH incumbent AND matched library-off arm!
    promote = (
        (ref_rate - inc_rate) >= min_gain_over_incumbent
        and exp_gain >= min_gain_over_library_off
        and regressions <= max_allowed_regressions
        and reverted == 0
    )
    reason = (
        "qualified_within_tested_scope_only"
        if promote
        else "hold_incumbent_insufficient_matched_gain_or_regression"
    )
    return PairedPromotionAssessment(
        tested_scope=tested_scope,
        incumbent_pass_rate=round(inc_rate, 6),
        refined_pass_rate=round(ref_rate, 6),
        library_off_pass_rate=round(lib_off_rate, 6),
        experience_gain_over_library_off=round(exp_gain, 6),
        regressions_on_incumbent_passes=regressions,
        skill_use_count=skill_use,
        skill_misuse_count=skill_misuse,
        censored_review_count=censored,
        reverted_count=reverted,
        ood_policy_used=ood_policy,
        promote_within_tested_scope=promote,
        reason=reason,
    )
