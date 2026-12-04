"""Pinned Harness2 scheduler, offline adapter proposal runner, and editor transport accounting (T086: AT-H1)."""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from forgeproof.core.canonical import canonical_json
from forgeproof.lab.export import IsolatedSkillLibrary
from forgeproof.lab.mapping import TaskInput, TaskMapping
from forgeproof.lab.skills import (
    CompositionCheckResult,
    DeclarativeSkill,
    compute_skill_digest,
    validate_skill_composition,
)

_RUN_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z", re.ASCII)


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


@dataclass(frozen=True)
class ObservedProposalEvents:
    """Actual observed execution and editor transport events kept strictly separate from planned formulas."""

    solver_executions: int
    editor_stages: int
    retry_calls: int
    selection_calls: int
    reflection_calls: int
    executed_run_ids: tuple[str, ...]
    editor_stage_ids: tuple[str, ...]

    @property
    def total_editor_calls(self) -> int:
        return self.editor_stages + self.retry_calls + self.selection_calls + self.reflection_calls


@dataclass(frozen=True)
class ProposedSkillArtifact:
    """Declarative skill artifact bound to source view digest, model profile, composition result, and planned/observed counts."""

    run_id: str
    mode: str
    domain: str
    model_profile: str
    source_view_digest: str
    skill: DeclarativeSkill
    skill_digest: str
    composition_result: CompositionCheckResult
    planned: ScheduleActivityCounts
    observed: ObservedProposalEvents
    library_stored: bool


class OfflineExecutionAdapter(Protocol):
    def tasks(self, split: str = "all") -> list[str]: ...
    def domain_of(self, task_id: str) -> str: ...
    def task_prompt(self, task_id: str) -> str: ...
    def task_files(self, task_id: str) -> Path: ...
    def execute(self, task_id: str, harness_dir: Path, run_id: str, *, timeout: float | None = None) -> Path: ...
    def deliverable_text(self, run_dir: Path) -> str: ...
    def trajectory(self, run_dir: Path, *, obs_trunc: int) -> str: ...


class LocalOfflineTaskAdapter:
    """TaskMapping-backed local deterministic adapter matching OfflineAdapter without requiring external harness2 wheel."""

    def __init__(
        self,
        root: str | Path,
        tasks: list[TaskInput],
        *,
        solver_fn: Callable[[str, Path, Path], str] | None = None,
    ):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.mapping = TaskMapping(self.root / "approved-views", tasks, reuse=True)
        self._solver_fn = solver_fn
        self.execution_count = 0

    def tasks(self, split: str = "all") -> list[str]:
        return self.mapping.tasks(split)

    def domain_of(self, task_id: str) -> str:
        return self.mapping.domain_of(task_id)

    def task_prompt(self, task_id: str) -> str:
        return self.mapping.task_prompt(task_id)

    def task_files(self, task_id: str) -> Path:
        return self.mapping.task_files(task_id)

    def execute(self, task_id: str, harness_dir: Path, run_id: str, *, timeout: float | None = None) -> Path:
        if type(run_id) is not str or not run_id or any(not _RUN_PART.fullmatch(p) for p in run_id.split("/")):
            raise ValueError("unsafe run ID")
        task_dir = self.mapping.task_files(task_id)
        run_dir = self.root / "executions" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        if not run_dir.resolve().is_relative_to((self.root / "executions").resolve()):
            raise ValueError("run outside execution root")
        if self._solver_fn is not None:
            answer = self._solver_fn(task_id, task_dir, Path(harness_dir))
        else:
            files = sorted(p.name for p in task_dir.iterdir() if p.is_file() and not p.is_symlink())
            answer = f"SOLVED:{task_id}:files={','.join(files)}\n"
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=run_dir, delete=False) as handle:
            tmp = Path(handle.name)
            handle.write(answer)
        try:
            os.replace(tmp, run_dir / "answer.txt")
        finally:
            tmp.unlink(missing_ok=True)
        self.execution_count += 1
        return run_dir

    def deliverable_text(self, run_dir: Path) -> str:
        root = (self.root / "executions").resolve()
        path = Path(run_dir).resolve()
        if not path.is_relative_to(root):
            raise ValueError("run outside execution root")
        return (path / "answer.txt").read_text(encoding="utf-8")

    def trajectory(self, run_dir: Path, *, obs_trunc: int) -> str:
        if type(obs_trunc) is not int or obs_trunc < 0:
            raise ValueError("invalid truncation bound")
        answer = self.deliverable_text(run_dir)
        return f"[ACTION] Execute offline task fixture\n[OBSERVATION] {answer.strip()}\n"[:obs_trunc]


def compute_adapter_source_view_digest(adapter: OfflineExecutionAdapter) -> str:
    """Compute canonical SHA-256 over approved task prompts and files exposed by an offline adapter."""
    entries: list[dict[str, Any]] = []
    for task_id in sorted(adapter.tasks()):
        root = Path(adapter.task_files(task_id))
        files_map: dict[str, str] = {}
        for path in sorted(root.iterdir()):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"unsafe file in approved task view for '{task_id}'")
            files_map[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append(
            {
                "task_id": task_id,
                "domain": adapter.domain_of(task_id),
                "prompt": adapter.task_prompt(task_id),
                "files": files_map,
            }
        )
    return hashlib.sha256(
        b"forgeproof.source_view.v1\x00" + canonical_json({"tasks": entries})
    ).hexdigest()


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
    if type(run_id) is not str or not _RUN_PART.fullmatch(run_id):
        raise ValueError("invalid run_id")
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
    all_ids = baselines + probes + finals + editors
    if len(all_ids) != len(set(all_ids)):  # a set-based count would otherwise hide this silently
        raise ValueError("duplicate typed run IDs in schedule")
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


def propose_skill_with_offline_adapter(
    *,
    run_id: str,
    adapter: OfflineExecutionAdapter,
    editor_fn: Callable[[str, list[dict[str, str]], DeclarativeSkill | None], tuple[DeclarativeSkill, dict[str, int]]],
    model_profile: str,
    immutable_policy_text: str,
    token_budget: int,
    mode: str = "single_mode",
    existing_skills: list[DeclarativeSkill] | None = None,
    library: IsolatedSkillLibrary | None = None,
    harness_dir: Path | None = None,
    obs_trunc: int = 1000,
) -> ProposedSkillArtifact:
    """Execute a scoped Harness2 proposal through the offline adapter, record observed events separately, and validate composition."""
    if type(run_id) is not str or not run_id or not _RUN_PART.fullmatch(run_id):
        raise ValueError("invalid run_id")
    tasks = adapter.tasks()
    if not tasks:
        raise ValueError("adapter exposes no approved tasks")
    domains = {adapter.domain_of(t) for t in tasks}
    if len(domains) != 1:
        raise ValueError("scoped proposal requires tasks from a single domain")
    domain = next(iter(domains))

    source_view_digest = compute_adapter_source_view_digest(adapter)
    planned = simulate_harness2_schedule(run_id=run_id, mode=mode, k_tasks=len(tasks))
    effective_harness_dir = harness_dir if harness_dir is not None else Path(".")

    executed_runs: list[str] = []
    observed_editor_stages: list[str] = []
    retry_total = 0
    selection_total = 0
    reflection_total = 0
    proposed_skill: DeclarativeSkill | None = None

    def _run_solver(task_id: str, logical_id: str) -> dict[str, str]:
        safe_id = logical_id.replace(":", "_")
        run_dir = adapter.execute(task_id, effective_harness_dir, safe_id)
        executed_runs.append(logical_id)
        return {
            "task_id": task_id,
            "run_id": logical_id,
            "deliverable": adapter.deliverable_text(run_dir),
            "trajectory": adapter.trajectory(run_dir, obs_trunc=obs_trunc),
        }

    # 1. Shared baseline solver runs across approved tasks.
    baseline_traces = [_run_solver(t, f"{run_id}:base:{i}") for i, t in enumerate(tasks)]
    active_modes = ("m1",) if mode == "single_mode" else ("m1", "m2")

    # 2. Editor improvement stages + probe/final executions recording ACTUAL observed events.
    for m in active_modes:
        for i, task_id in enumerate(tasks):
            stage_traces = [baseline_traces[i]]
            for s in range(3):
                stage_id = f"{run_id}:{m}:edit:{i}:{s}"
                candidate, counts = editor_fn(stage_id, list(stage_traces), proposed_skill)
                observed_editor_stages.append(stage_id)
                retry_total += int(counts.get("retry_calls", 0))
                selection_total += int(counts.get("selection_calls", 0))
                reflection_total += int(counts.get("reflection_calls", 0))
                proposed_skill = candidate
                if s < 2:
                    probe_trace = _run_solver(task_id, f"{run_id}:{m}:probe:{i}:{s}")
                    stage_traces.append(probe_trace)
            final_trace = _run_solver(task_id, f"{run_id}:{m}:final:{i}")
            stage_traces.append(final_trace)

    if proposed_skill is None:
        raise RuntimeError("editor produced no declarative skill proposal")

    composition_skills = list(existing_skills or []) + [proposed_skill]
    comp = validate_skill_composition(
        composition_skills,
        immutable_policy_text=immutable_policy_text,
        model_scope=model_profile,
        token_budget=token_budget,
    )
    skill_digest = compute_skill_digest(proposed_skill)
    observed = ObservedProposalEvents(
        solver_executions=len(executed_runs),
        editor_stages=len(observed_editor_stages),
        retry_calls=retry_total,
        selection_calls=selection_total,
        reflection_calls=reflection_total,
        executed_run_ids=tuple(executed_runs),
        editor_stage_ids=tuple(observed_editor_stages),
    )

    stored = False
    if library is not None and comp.valid:
        library.put(
            run_id=run_id,
            domain=domain,
            skill_name=proposed_skill.skill_id,
            payload={
                "skill_id": proposed_skill.skill_id,
                "version": proposed_skill.version,
                "source_version": proposed_skill.source_version,
                "source_view_digest": source_view_digest,
                "model_profile": model_profile,
                "skill_digest": skill_digest,
                "composition_valid": comp.valid,
                "total_chars": comp.total_chars,
                "total_tokens": comp.total_tokens,
            },
        )
        stored = True

    return ProposedSkillArtifact(
        run_id=run_id,
        mode=mode,
        domain=domain,
        model_profile=model_profile,
        source_view_digest=source_view_digest,
        skill=proposed_skill,
        skill_digest=skill_digest,
        composition_result=comp,
        planned=planned,
        observed=observed,
        library_stored=stored,
    )
