"""Prospective paired evaluation across frozen incumbent, refined, and library-off arms (T093: AT-H3/H4/L1/L2)."""
from __future__ import annotations

import math
import random
from collections import Counter
from dataclasses import dataclass

REVIEW_OUTCOMES = frozenset({"ACCEPTED", "REJECTED", "MERGED_THEN_REVERTED", "CENSORED_UNOBSERVED"})
VALID_ARMS = frozenset({"incumbent", "refined", "library_off"})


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
    family_count: int = 0
    observed_refined_review_count: int = 0
    missing_run_count: int = 0
    missing_tasks_by_arm: tuple[tuple[str, tuple[str, ...]], ...] = ()
    incumbent_gain_ci95: tuple[float, float] = (0.0, 0.0)
    experience_gain_ci95: tuple[float, float] = (0.0, 0.0)
    cost_ratio: float = 0.0
    # Reviewer outcomes per arm over the matched tasks; censored outcomes are counted, never imputed.
    review_outcomes_by_arm: tuple[tuple[str, tuple[tuple[str, int], ...]], ...] = ()


def _family_bootstrap_ci(
    family_diffs: list[float],
    *,
    seed: int = 20261202,
    resamples: int = 500,
) -> tuple[float, float]:
    if not family_diffs:
        return (0.0, 0.0)
    if len(family_diffs) == 1:
        v = round(family_diffs[0], 6)
        return (v, v)
    rng = random.Random(seed)
    n = len(family_diffs)
    means: list[float] = []
    for _ in range(resamples):
        sample = [family_diffs[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(0.025 * resamples)]
    hi = means[min(resamples - 1, int(0.975 * resamples))]
    return (round(lo, 6), round(hi, 6))


def evaluate_paired_arms(
    observations: list[PairedArmObservation],
    *,
    tested_scope: tuple[str, ...],
    expected_task_ids: set[str] | frozenset[str] | None = None,
    min_gain_over_incumbent: float = 0.05,
    min_gain_over_library_off: float = 0.02,
    max_allowed_regressions: int = 0,
    min_families: int = 2,
    max_refined_rejections_over_incumbent: int = 0,
    min_observed_refined_reviews: int = 1,
    min_skill_uses: int = 1,
    max_allowed_skill_misuses: int = 0,
    min_ci95_lower: float = 0.0,
    max_cost_ratio: float | None = 2.0,
    seed: int = 20261202,
) -> PairedPromotionAssessment:
    """Compare frozen incumbent, refined, and matched library-off arms with frozen-population, family-CI, and cost rules."""
    if not observations:
        raise ValueError("observations must be non-empty")
    for param_name, val in (
        ("min_gain_over_incumbent", min_gain_over_incumbent),
        ("min_gain_over_library_off", min_gain_over_library_off),
        ("min_ci95_lower", min_ci95_lower),
    ):
        if type(val) not in (int, float) or not math.isfinite(float(val)):
            raise ValueError(f"{param_name} must be finite")
    if min_ci95_lower < 0.0:
        raise ValueError("min_ci95_lower must be >= 0 so a CI containing zero can never promote")
    if max_cost_ratio is not None and (
        type(max_cost_ratio) not in (int, float) or not math.isfinite(float(max_cost_ratio)) or max_cost_ratio <= 0.0
    ):
        raise ValueError("max_cost_ratio must be a positive finite number or None")

    # A family bootstrap over a single family has zero width and would fake certainty.
    if type(min_families) is not int or min_families < 2:
        raise ValueError("min_families must be an integer >= 2")

    seen_keys: set[tuple[str, str]] = set()
    task_families: dict[str, str] = {}
    for obs in observations:
        if any(type(v) is not bool for v in (obs.in_distribution, obs.tests_passed, obs.skill_used, obs.skill_misused)):
            raise ValueError(f"boolean fields must be real bools for task '{obs.task_id}'")
        if obs.arm not in VALID_ARMS:
            raise ValueError(f"invalid arm '{obs.arm}'")
        if obs.review_outcome not in REVIEW_OUTCOMES:
            raise ValueError(f"invalid review outcome '{obs.review_outcome}'")
        if type(obs.resource_cost) not in (int, float) or not math.isfinite(float(obs.resource_cost)) or obs.resource_cost < 0.0:
            raise ValueError(f"invalid non-finite or negative resource_cost for task '{obs.task_id}'")
        key = (obs.arm, obs.task_id)
        if key in seen_keys:
            raise ValueError(f"duplicate observation for arm='{obs.arm}' task_id='{obs.task_id}'")
        seen_keys.add(key)
        prev_fam = task_families.get(obs.task_id)
        if prev_fam is not None and prev_fam != obs.family_id:
            raise ValueError(f"conflicting family_id for task '{obs.task_id}'")
        task_families[obs.task_id] = obs.family_id

    in_dist = [o for o in observations if o.in_distribution]
    ood_exists = any(not o.in_distribution for o in observations)
    ood_policy = "safe_incumbent_default" if ood_exists else "none_observed"

    by_arm: dict[str, dict[str, PairedArmObservation]] = {"incumbent": {}, "refined": {}, "library_off": {}}
    for o in in_dist:
        by_arm[o.arm][o.task_id] = o

    # Freeze expected in-distribution task population: either caller-provided or union across all arms.
    observed_in_dist_tasks = set(by_arm["incumbent"]) | set(by_arm["refined"]) | set(by_arm["library_off"])
    population = set(expected_task_ids) if expected_task_ids is not None else observed_in_dist_tasks
    missing_by_arm_dict = {
        arm: tuple(sorted(population - set(by_arm[arm])))
        for arm in ("incumbent", "refined", "library_off")
    }
    missing_tasks_by_arm = tuple(
        (arm, missing) for arm, missing in sorted(missing_by_arm_dict.items()) if missing
    )
    missing_run_count = sum(len(missing) for _, missing in missing_tasks_by_arm)

    common_tasks = sorted(
        (set(by_arm["incumbent"]) & set(by_arm["refined"]) & set(by_arm["library_off"])) & population
    )
    if not common_tasks:
        raise ValueError("matched paired tasks across incumbent, refined, and library_off required")

    def pass_rate(arm: str) -> float:
        return sum(1.0 for t in common_tasks if by_arm[arm][t].tests_passed) / len(common_tasks)

    inc_rate = pass_rate("incumbent")
    ref_rate = pass_rate("refined")
    lib_off_rate = pass_rate("library_off")
    exp_gain = ref_rate - lib_off_rate

    # Family-clustered paired differences for uncertainty bounds.
    fam_inc_diffs: dict[str, list[float]] = {}
    fam_exp_diffs: dict[str, list[float]] = {}
    for t in common_tasks:
        fam = by_arm["refined"][t].family_id
        r_pass = 1.0 if by_arm["refined"][t].tests_passed else 0.0
        i_pass = 1.0 if by_arm["incumbent"][t].tests_passed else 0.0
        l_pass = 1.0 if by_arm["library_off"][t].tests_passed else 0.0
        fam_inc_diffs.setdefault(fam, []).append(r_pass - i_pass)
        fam_exp_diffs.setdefault(fam, []).append(r_pass - l_pass)

    family_ids = sorted(fam_inc_diffs)
    family_count = len(family_ids)
    fam_inc_means = [sum(fam_inc_diffs[f]) / len(fam_inc_diffs[f]) for f in family_ids]
    fam_exp_means = [sum(fam_exp_diffs[f]) / len(fam_exp_diffs[f]) for f in family_ids]
    inc_gain_ci95 = _family_bootstrap_ci(fam_inc_means, seed=seed)
    exp_gain_ci95 = _family_bootstrap_ci(fam_exp_means, seed=seed + 1)

    regressions = sum(
        1
        for t in common_tasks
        if by_arm["incumbent"][t].tests_passed and not by_arm["refined"][t].tests_passed
    )
    skill_use = sum(1 for t in common_tasks if by_arm["refined"][t].skill_used)
    skill_misuse = sum(1 for t in common_tasks if by_arm["refined"][t].skill_misused)
    censored = sum(1 for o in observations if o.review_outcome == "CENSORED_UNOBSERVED")
    observed_refined_reviews = sum(
        1 for t in common_tasks if by_arm["refined"][t].review_outcome != "CENSORED_UNOBSERVED"
    )
    reverted = sum(1 for o in observations if o.review_outcome == "MERGED_THEN_REVERTED")
    # Matched-arm contamination checks: the library-off control must not use skills.
    library_off_skill_uses = sum(1 for t in common_tasks if by_arm["library_off"][t].skill_used)
    # Out-of-distribution work must stay on the safe incumbent default, never the refined or library-off arm.
    ood_non_incumbent = sum(1 for o in observations if not o.in_distribution and o.arm != "incumbent")
    review_counts = {
        arm: Counter(by_arm[arm][t].review_outcome for t in common_tasks)
        for arm in ("incumbent", "refined", "library_off")
    }
    refined_rejections = review_counts["refined"]["REJECTED"]
    incumbent_rejections = review_counts["incumbent"]["REJECTED"]

    inc_total_cost = sum(float(by_arm["incumbent"][t].resource_cost) for t in common_tasks)
    ref_total_cost = sum(float(by_arm["refined"][t].resource_cost) for t in common_tasks)
    cost_ratio = (ref_total_cost / inc_total_cost) if inc_total_cost > 0.0 else (0.0 if ref_total_cost == 0.0 else math.inf)

    # Check all promotion gates explicitly with clear failure reasons.
    reasons: list[str] = []
    if missing_run_count > 0:
        reasons.append("incomplete_arm_coverage")
    if family_count < min_families:
        reasons.append(f"insufficient_families:{family_count}<{min_families}")
    if observed_refined_reviews < min_observed_refined_reviews:
        reasons.append(f"insufficient_observed_reviews:{observed_refined_reviews}<{min_observed_refined_reviews}")
    if skill_use < min_skill_uses:
        reasons.append(f"insufficient_skill_usage:{skill_use}<{min_skill_uses}")
    if skill_misuse > max_allowed_skill_misuses:
        reasons.append(f"skill_misuse_exceeded:{skill_misuse}>{max_allowed_skill_misuses}")
    if (ref_rate - inc_rate) < min_gain_over_incumbent:
        reasons.append("insufficient_gain_over_incumbent")
    if exp_gain < min_gain_over_library_off:
        reasons.append("insufficient_gain_over_library_off")
    # Strict: a lower bound exactly at the threshold (0.0 by default) still includes "no improvement".
    if inc_gain_ci95[0] <= min_ci95_lower or exp_gain_ci95[0] <= min_ci95_lower:
        reasons.append("family_uncertainty_below_threshold")
    if regressions > max_allowed_regressions:
        reasons.append(f"regressions_exceeded:{regressions}>{max_allowed_regressions}")
    if library_off_skill_uses > 0:
        reasons.append(f"library_off_arm_used_skills:{library_off_skill_uses}")
    if ood_non_incumbent > 0:
        reasons.append(f"ood_work_not_on_incumbent:{ood_non_incumbent}")
    if refined_rejections - incumbent_rejections > max_refined_rejections_over_incumbent:
        reasons.append(f"refined_review_rejections_exceed_incumbent:{refined_rejections}>{incumbent_rejections}")
    if reverted > 0:
        reasons.append(f"reverted_outcomes_present:{reverted}")
    if max_cost_ratio is not None and cost_ratio > max_cost_ratio:
        reasons.append(f"cost_ratio_exceeded:{round(cost_ratio, 4)}>{max_cost_ratio}")

    promote = len(reasons) == 0
    reason = "qualified_within_tested_scope_only" if promote else ";".join(reasons)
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
        family_count=family_count,
        observed_refined_review_count=observed_refined_reviews,
        missing_run_count=missing_run_count,
        missing_tasks_by_arm=missing_tasks_by_arm,
        incumbent_gain_ci95=inc_gain_ci95,
        experience_gain_ci95=exp_gain_ci95,
        cost_ratio=round(cost_ratio, 6) if math.isfinite(cost_ratio) else math.inf,
        review_outcomes_by_arm=tuple(
            (arm, tuple(sorted(counts.items()))) for arm, counts in sorted(review_counts.items())
        ),
    )
