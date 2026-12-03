"""Pinned Harness2 scheduler and editor transport accounting for declarative skill proposals (T086: AT-H1)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScheduleActivityCounts:
    run_id: str
    mode: str  # "single_mode" | "shared_base_dual"
    k_tasks: int
    baseline_solver_ids: tuple[str, ...]
    probe_solver_ids: tuple[str, ...]
    final_solver_ids: tuple[str, ...]
    editor_stage_ids: tuple[str, ...]
    retry_calls: int
    selection_calls: int
    reflection_calls: int

    @property
    def planned_solver_executions(self) -> int:
        return len(set(self.baseline_solver_ids) | set(self.probe_solver_ids) | set(self.final_solver_ids))

    @property
    def planned_improvement_stages(self) -> int:
        return len(set(self.editor_stage_ids))

    @property
    def total_editor_calls(self) -> int:
        return self.planned_improvement_stages + self.retry_calls + self.selection_calls + self.reflection_calls


def simulate_harness2_schedule(
    *,
    run_id: str,
    mode: str,
    k_tasks: int,
    retry_calls: int = 0,
    selection_calls: int = 0,
    reflection_calls: int = 0,
) -> ScheduleActivityCounts:
    """Compute distinct typed run IDs matching Harness2 planned recursion formulas (AT-H1).

    - single_mode: 4k solver executions (1k baseline + 2k probes + 1k final) and 3k editor improvement stages.
    - shared_base_dual: 7k solver executions (1k shared baseline + 4k probes + 2k finals) and 6k editor stages.
    """
    if mode not in ("single_mode", "shared_base_dual") or type(k_tasks) is not int or k_tasks < 1:
        raise ValueError("invalid mode or k_tasks")
    if any(type(v) is not int or v < 0 for v in (retry_calls, selection_calls, reflection_calls)):
        raise ValueError("extra call counts must be non-negative integers")

    baselines = tuple(f"{run_id}:base:{i}" for i in range(k_tasks))
    if mode == "single_mode":
        probes = tuple(f"{run_id}:m1:probe:{i}:{p}" for i in range(k_tasks) for p in range(2))
        finals = tuple(f"{run_id}:m1:final:{i}" for i in range(k_tasks))
        editors = tuple(f"{run_id}:m1:edit:{i}:{s}" for i in range(k_tasks) for s in range(3))
    else:
        probes = tuple(
            f"{run_id}:{m}:probe:{i}:{p}"
            for m in ("m1", "m2")
            for i in range(k_tasks)
            for p in range(2)
        )
        finals = tuple(f"{run_id}:{m}:final:{i}" for m in ("m1", "m2") for i in range(k_tasks))
        editors = tuple(
            f"{run_id}:{m}:edit:{i}:{s}"
            for m in ("m1", "m2")
            for i in range(k_tasks)
            for s in range(3)
        )
    return ScheduleActivityCounts(
        run_id=run_id,
        mode=mode,
        k_tasks=k_tasks,
        baseline_solver_ids=baselines,
        probe_solver_ids=probes,
        final_solver_ids=finals,
        editor_stage_ids=editors,
        retry_calls=retry_calls,
        selection_calls=selection_calls,
        reflection_calls=reflection_calls,
    )
