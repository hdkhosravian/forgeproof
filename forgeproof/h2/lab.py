"""`forgeproof h2 lab`: upstream Harness² task streams on a Forgeproof task set (ADR 0017).

Library on: `run_domain` per domain, so later tasks read what earlier ones adopted. Library off: `run_task` per task
with no library, the matched arm for comparison. Every chosen run is then scored with the sealed tests by the upstream
judge. Adopted harnesses stay in the output library until an owner signs one with `forgeproof h2 approve`.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .adapter import ForgeproofAdapter
from .channel import make_channel

from harness2.core import judge  # noqa: E402  (load_upstream ran when .adapter was imported)
from harness2.core.schedule import mode_token, run_domain, run_task  # noqa: E402


def run_lab(tasks: Path, out: Path, *, k: int = 1, mode: str = "parallel", solver_model: str = "claude-agent/haiku",
            improver_model: str = "claude-agent/haiku", library_off: bool = False, launcher=None, prop=None) -> dict:
    out = Path(out).resolve()
    adapter = ForgeproofAdapter(tasks, out, solver_model=solver_model, improver_model=improver_model, launcher=launcher)
    prop = prop or make_channel(improver_model, audit_dir=out / "audit")
    modes = (mode_token(mode),)
    started = time.time()
    domains: dict[str, list[str]] = {}
    for task_id in adapter.tasks():
        domains.setdefault(adapter.domain_of(task_id), []).append(task_id)
    library_root = out / "library" / f"k{k}"
    for domain, ids in domains.items():
        if library_off:
            for task_id in ids:
                run_task(task_id, k, adapter=adapter, prop=prop, runs_root=adapter.spec.runs_root, modes=modes,
                         selector_prop=prop)
        else:  # selector_prop: upstream would otherwise build its own (Vertex) channel for selection and reflection
            run_domain(domain, ids, k, adapter=adapter, prop=prop, runs_root=adapter.spec.runs_root,
                       library_root=library_root, modes=modes, selector_prop=prop)
    selections = [json.loads(p.read_text()) for p in sorted(adapter.spec.runs_root.glob("*/*/selection/*/selection.json"))]
    rows = []
    for s in judge.judge_selections(adapter, selections):
        raw = s.raw or {}
        rows.append({"task": s.task_id, "chosen": s.label, "base_kept": s.chosen_is_base, "score": raw.get("score"),
                     "passed": raw.get("passed"), "error": s.error})
    report = {"library": "off" if library_off else str(library_root), "k": k, "mode": mode,
              "solver_model": solver_model, "improver_model": improver_model,
              "wall_s": round(time.time() - started), "executions": adapter.execution_count,
              "improver_calls": len(getattr(prop, "_calls", [])), "tasks": rows,
              "mean_score": round(sum(r["score"] or 0 for r in rows) / len(rows), 4) if rows else None}
    (out / "lab.json").write_text(json.dumps(report, indent=2))
    return report
