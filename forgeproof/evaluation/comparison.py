"""Matched-condition search evaluation with family-clustered uncertainty and failure attribution (T084: AT-M4)."""
from __future__ import annotations

import random
from dataclasses import dataclass

FAILURE_CATEGORIES = frozenset({"none", "infrastructure", "index", "model", "test"})


@dataclass(frozen=True)
class TaskRunObservation:
    task_id: str
    family_id: str
    arm: str  # "single_attempt" | "search"
    selected_correct: bool
    any_correct: bool
    abstained: bool
    failure_category: str  # in FAILURE_CATEGORIES
    reviewer_interventions: int
    workload_calls: int
    resource_cost_units: float


@dataclass(frozen=True)
class FamilyClusteredReport:
    arm: str
    family_count: int
    task_count: int
    selected_correct_rate: float
    selected_ci95: tuple[float, float]
    any_correct_rate: float
    any_ci95: tuple[float, float]
    abstention_rate: float
    failure_counts: dict[str, int]
    total_reviewer_interventions: int
    total_workload_calls: int
    total_resource_cost: float


def _cluster_bootstrap_ci(
    family_rates: list[float],
    *,
    seed: int = 20261202,
    resamples: int = 500,
) -> tuple[float, float]:
    if not family_rates:
        return (0.0, 0.0)
    if len(family_rates) == 1:
        v = family_rates[0]
        return (v, v)
    rng = random.Random(seed)
    n = len(family_rates)
    means: list[float] = []
    for _ in range(resamples):
        sample = [family_rates[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo = means[int(0.025 * resamples)]
    hi = means[min(resamples - 1, int(0.975 * resamples))]
    return (round(lo, 6), round(hi, 6))


def compare_search_arms(
    observations: list[TaskRunObservation],
    *,
    seed: int = 20261202,
) -> dict[str, FamilyClusteredReport]:
    """Compare selected-correct and any-correct outcomes across matched arms with family-clustered CIs."""
    by_arm: dict[str, list[TaskRunObservation]] = {}
    for obs in observations:
        if obs.failure_category not in FAILURE_CATEGORIES:
            raise ValueError(f"unknown failure category '{obs.failure_category}'")
        by_arm.setdefault(obs.arm, []).append(obs)

    reports: dict[str, FamilyClusteredReport] = {}
    for arm, items in sorted(by_arm.items()):
        # Group by family so repeated tasks from the same repo family do not inflate sample size.
        fam_sel: dict[str, list[float]] = {}
        fam_any: dict[str, list[float]] = {}
        failures = {k: 0 for k in sorted(FAILURE_CATEGORIES) if k != "none"}
        for item in items:
            fam_sel.setdefault(item.family_id, []).append(1.0 if item.selected_correct else 0.0)
            fam_any.setdefault(item.family_id, []).append(1.0 if item.any_correct else 0.0)
            if item.failure_category != "none":
                failures[item.failure_category] += 1

        family_ids = sorted(fam_sel.keys())
        sel_means = [sum(fam_sel[f]) / len(fam_sel[f]) for f in family_ids]
        any_means = [sum(fam_any[f]) / len(fam_any[f]) for f in family_ids]

        n = len(items)
        reports[arm] = FamilyClusteredReport(
            arm=arm,
            family_count=len(family_ids),
            task_count=n,
            selected_correct_rate=round(sum(sel_means) / len(sel_means), 6),
            selected_ci95=_cluster_bootstrap_ci(sel_means, seed=seed),
            any_correct_rate=round(sum(any_means) / len(any_means), 6),
            any_ci95=_cluster_bootstrap_ci(any_means, seed=seed + 1),
            abstention_rate=round(sum(1 for i in items if i.abstained) / n, 6),
            failure_counts=failures,
            total_reviewer_interventions=sum(i.reviewer_interventions for i in items),
            total_workload_calls=sum(i.workload_calls for i in items),
            total_resource_cost=round(sum(i.resource_cost_units for i in items), 6),
        )
    return reports
