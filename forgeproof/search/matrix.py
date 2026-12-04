"""Bounded diagnostic patch-by-test matrix scheduler (T077: AT-S1, AT-S2)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class DiagnosticCellResult:
    candidate_id: str  # "BASE" or candidate ID
    test_id: str
    status: str  # "PASS" | "FAIL" | "UNKNOWN" | "MALFORMED_DIAGNOSTIC"
    hard_rejects_candidate: bool  # always False for T3 diagnostic tests
    detail: str = ""


@dataclass(frozen=True)
class DiagnosticMatrix:
    cells: dict[tuple[str, str], DiagnosticCellResult]
    executed_count: int
    budget_cap: int

    def cell(self, candidate_id: str, test_id: str) -> DiagnosticCellResult:
        return self.cells.get(
            (candidate_id, test_id),
            DiagnosticCellResult(candidate_id, test_id, "UNKNOWN", False, "not_sampled"),
        )

    def discriminating_tests(self, cand_a: str, cand_b: str) -> tuple[str, ...]:
        test_ids = sorted({tid for (_, tid) in self.cells})
        diffs = []
        for tid in test_ids:
            sa = self.cell(cand_a, tid).status
            sb = self.cell(cand_b, tid).status
            if sa in ("PASS", "FAIL") and sb in ("PASS", "FAIL") and sa != sb:
                diffs.append(tid)
        return tuple(diffs)


def run_diagnostic_matrix(
    *,
    candidates: tuple[str, ...],
    test_ids: tuple[str, ...],
    approved_test_ids: frozenset[str],
    budget_cap: int,
    run_cell_fn: Callable[[str, str], tuple[str, str]],
) -> DiagnosticMatrix:
    """Run only approved diagnostic tests; schedule isolated (BASE + candidates) x diagnostic tests under finite cell budget.

    Missing/unscheduled cells stay UNKNOWN; malformed or failing T3 tests remain strictly diagnostic
    and never hard-reject a candidate (AT-S1).
    """
    if type(budget_cap) is not int or budget_cap < 0:
        raise ValueError("budget_cap must be an integer >= 0")
    if "BASE" in candidates or len(set(candidates)) != len(candidates) or len(set(test_ids)) != len(test_ids):
        raise ValueError("candidates and test_ids must be unique and BASE is reserved")
    if not set(test_ids) <= set(approved_test_ids):
        raise ValueError(f"unapproved diagnostic tests cannot run: {sorted(set(test_ids) - set(approved_test_ids))}")
    subjects = ("BASE",) + tuple(candidates)
    cells: dict[tuple[str, str], DiagnosticCellResult] = {}
    executed = 0

    for tid in test_ids:
        for subj in subjects:
            if executed >= budget_cap:
                cells[(subj, tid)] = DiagnosticCellResult(subj, tid, "UNKNOWN", False, "budget_exhausted")
                continue
            executed += 1
            try:
                raw_status, detail = run_cell_fn(subj, tid)
            except OSError as exc:  # includes TimeoutError/ConnectionError: infrastructure, zero evidence credit
                cells[(subj, tid)] = DiagnosticCellResult(subj, tid, "UNKNOWN", False, f"infrastructure_failure: {exc}")
                continue
            except Exception as exc:
                cells[(subj, tid)] = DiagnosticCellResult(subj, tid, "MALFORMED_DIAGNOSTIC", False, str(exc))
                continue
            if raw_status not in ("PASS", "FAIL", "MALFORMED_DIAGNOSTIC"):
                cells[(subj, tid)] = DiagnosticCellResult(subj, tid, "UNKNOWN", False, detail)
            else:
                cells[(subj, tid)] = DiagnosticCellResult(subj, tid, raw_status, False, detail)

    return DiagnosticMatrix(cells=cells, executed_count=executed, budget_cap=budget_cap)
