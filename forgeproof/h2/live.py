"""`forgeproof h2 run`: one live Harness² step on a task in this repository, then the normal signed pipeline
(ADR 0017).

1. Upstream `run_task` at k=1 on top of the approved release (or the base harness), code frozen: the improver may
   not add or change scripts or plugins here.
2. If the chosen rollout fails the owner checks and the budget allows, escalate once to k=`k_max`.
3. The chosen patch goes through `engine.run_task` (contract, owner checks, signed packet, verify, human apply).
Reflection writes only to the pending library under `.git/forgeproof/h2/pending`; the release never changes here.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from ..local.common import git
from ..local.engine import run_task as run_pipeline
from ..local.proposer import StaticProposer
from ..local.workspace import Workspace
from . import release
from .adapter import ForgeproofAdapter
from .channel import make_channel

from harness2.core import library as library_store  # noqa: E402
from harness2.core.schedule import run_task  # noqa: E402
from harness2.substrate.opencode import OPENCODE_SURFACE  # noqa: E402


def run_live(ws: Workspace, *, text: str, scope: list[str] | None = None, k_max: int = 3, budget_s: int = 3600,
             solver_model: str = "claude-agent/haiku", improver_model: str = "claude-agent/haiku",
             intent: str | None = None, launcher=None, prop=None) -> dict:
    ws.require()
    config = ws.config()
    head = git("rev-parse", "HEAD", cwd=ws.repo).decode().strip()
    tree = release.current(ws)
    from harness2.core import tree as _tree
    stamp = json.dumps(_tree.read_tree(OPENCODE_SURFACE, tree), sort_keys=True) if tree else ""
    # The release is part of the key, so a changed or revoked release never reuses an older base harness.
    key = hashlib.sha256(f"{head}\0{text}\0{scope}\0{intent}\0{stamp}".encode()).hexdigest()[:16]
    out = ws.root / "h2" / "live" / key
    out.mkdir(parents=True, exist_ok=True)
    commands = config["commands"]
    taskset = out / "tasks.json"
    taskset.write_text(json.dumps({"name": "live", "tasks": [{
        "id": "task", "domain": "live", "repo": str(ws.repo), "ref": head, "text": text,
        "scope": scope or config["scope"], "protected": config.get("protected", []),
        "checks": [c["run"] for c in commands], "check_timeout": max((c["timeout_s"] for c in commands), default=600)}]}))
    started = time.time()
    adapter = ForgeproofAdapter(taskset, out, solver_model=solver_model, improver_model=improver_model,
                                timeout=min(1800, budget_s), launcher=launcher, code_policy="frozen",
                                base_tree=tree)
    prop = prop or make_channel(improver_model, audit_dir=out / "audit", timeout=min(1800, budget_s))
    pending = {"agg": library_store.Library(root=ws.root / "h2" / "pending", domain="live", surface=OPENCODE_SURFACE)}
    steps = []
    for k in (1, k_max):
        if steps and (k <= steps[-1]["k"] or time.time() - started > budget_s / 2):
            break  # escalate only once, and only with at least half the time budget left
        run_task("task", k, adapter=adapter, prop=prop, runs_root=adapter.spec.runs_root, modes=("agg",),
                 libraries=pending, selector_prop=prop)
        found = next(adapter.spec.runs_root.glob(f"*agg{k}/task/selection/agg{k}/selection.json"), None)
        sel = json.loads(found.read_text()) if found else {}  # none when no rollout delivered anything
        run_dir = Path(sel["chosen_run_dir"]) if sel.get("chosen_run_dir") else None
        summary = json.loads((run_dir / "summary.json").read_text()) if run_dir else {}
        steps.append({"k": k, "chosen": sel.get("chosen_label"), "base_kept": sel.get("chosen_is_base"),
                      "checks_passed": bool(summary.get("checks_passed")), "run_dir": str(run_dir or "")})
        if summary.get("checks_passed"):
            break
    best = next((s for s in reversed(steps) if s["checks_passed"]), steps[-1])
    patch = (Path(best["run_dir"]) / "patch.diff").read_bytes() if best["run_dir"] else b""
    result = run_pipeline(ws, text=text, scope=scope, proposer=StaticProposer(patch), intent=intent or f"h2/{key}")
    return {**result, "h2": {"steps": steps, "submitted": best, "executions": adapter.execution_count,
                             "improver_calls": len(getattr(prop, "_calls", [])), "wall_s": round(time.time() - started),
                             "pending_library": str(ws.root / "h2" / "pending")}}
