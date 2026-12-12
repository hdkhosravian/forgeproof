"""`forgeproof` command: init, run, status, verify, apply."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

from .common import LocalError, repo_root
from .engine import apply_packet, run_task, verify_packet
from .proposer import OpenCodeProposer, StaticProposer
from .workspace import Workspace


def _workspace() -> Workspace:
    return Workspace(repo_root(Path.cwd()))


def _print(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _agent(config: dict, extra: list[str] | None = None) -> str:
    """The configured agent; the default worker also gets the programs of the owner's checks (worker_agent_for)."""
    from .proposer import WORKER_AGENT, worker_agent_for
    agent = config["proposer"]["agent"]
    if agent != WORKER_AGENT:
        return agent
    return worker_agent_for([c["run"] for c in config.get("commands", [])] + list(extra or [])
                            + [config.get("diagnostic_command") or ""])


def _team(ws: Workspace, args) -> dict:
    from .roles import OpenCodeRole
    from .team import STRATEGIES, Candidate, Strategy, run_team
    config = ws.config()
    p = config["proposer"]
    agent = _agent(config, args.check)
    models = [m for m in args.models.split(",") if m]
    families = list(STRATEGIES)
    from .lab import record_trajectory, skills_prompt
    guidance = skills_prompt(ws, args.task)
    extra = f"\n\nLearned guidance (approved skills):\n{guidance}" if guidance else ""
    harness = _harness(ws, args)
    cands = []
    for i in range(max(1, args.candidates)):
        model, family = models[i % len(models)], families[i % len(families)]
        inner = OpenCodeProposer(agent, model, p["timeout_s"], harness=harness)
        cands.append(Candidate(f"c{i + 1}-{family}", family, Strategy(inner, family, extra), model))
    mk = lambda role, model: OpenCodeRole(role, agent, model, p["timeout_s"])  # noqa: E731
    record = lambda row: record_trajectory(ws, row)  # noqa: E731
    opt = lambda name, default=None: getattr(args, name, None) or default  # noqa: E731
    challenger_model = opt("challenger_model", models[-1])
    return run_team(
        ws, text=args.task, scope=args.scope or None, candidates=cands, mode=args.mode, intent=args.intent,
        diagnostics=None if args.no_diagnostics else mk("diagnostic_author", opt("diagnostic_model", models[-1])),
        reviewer=None if args.no_review else mk("reviewer", args.reviewer_model),
        selector=mk("selector", opt("selector_model", args.reviewer_model)),
        challenger=(lambda extra_text: Strategy(OpenCodeProposer(agent, challenger_model, p["timeout_s"],
                                                                 harness=harness), "minimal",
                                                extra_text)) if args.mode == "extreme" else None,
        breaker=None if getattr(args, "no_breakers", False) else mk("breaker", opt("breaker_model", models[-1])),
        critic=None if getattr(args, "no_critic", False) else mk("test_critic", opt("critic_model", "claude-agent/sonnet")),
        max_repairs=0 if getattr(args, "no_repair", False) else int(getattr(args, "max_repairs", 3)),
        waves=args.waves, record=record, commands=args.check or None,
        challenger_model=challenger_model if args.mode == "extreme" else None,
        challenge="always" if getattr(args, "always_challenge", False) else "auto",
        polish_round=not getattr(args, "no_polish", False))


def _harness(ws: Workspace, args):
    """The approved Harness² release when --harness is given (ADR 0017); refuses to run without one."""
    if not getattr(args, "harness", False):
        return None
    from ..h2 import release
    tree = release.current(ws)
    if tree is None:
        raise LocalError("no approved harness; run `forgeproof h2 approve` first", "H2_RELEASE")
    return tree


def _h2(ws: Workspace, args) -> dict:
    from ..h2 import release
    if args.h2_op == "approve":
        return release.approve(ws, Path(args.tree), args.reviewer, allow_code=args.allow_code)
    if args.h2_op == "revoke":
        return {"revoked": release.revoke(ws)}
    if args.h2_op == "show":
        tree = release.current(ws)
        return {"release": str(tree) if tree else None,
                "files": sorted(str(f.relative_to(tree)) for f in tree.rglob("*") if f.is_file()) if tree else []}
    if args.h2_op == "run":
        from ..h2.live import run_live
        return run_live(ws, text=args.task, scope=args.scope or None, k_max=args.k_max, budget_s=args.budget_s,
                        solver_model=args.solver_model, improver_model=args.improver_model, intent=args.intent)
    from ..h2.lab import run_lab
    return run_lab(Path(args.tasks), Path(args.out), k=args.k, mode=args.mode, solver_model=args.solver_model,
                   improver_model=args.improver_model, library_off=args.library_off)


def _lab(ws: Workspace, args) -> dict:
    from . import lab
    config = ws.config()
    p = config["proposer"]
    if args.lab_op == "propose":
        return lab.propose_skill(ws, lab.OpenCodeEditor(p["agent"], args.model), editor_id=args.model)
    if args.lab_op == "approve":
        return lab.approve_skill(ws, args.skill_id, args.reviewer)
    if args.lab_op == "revoke":
        lab.revoke_skill(ws, args.skill_id)
        return {"revoked": args.skill_id}
    if args.lab_op == "list":
        pending = sorted(x.stem for x in (ws.root / "lab" / "skills" / "pending").glob("*.json"))
        return {"trajectories": len(lab.read_trajectories(ws)), "pending": pending,
                "approved": [s["skill_id"] for s in lab.approved_skills(ws)]}
    tasks = json.loads(Path(args.tasks).read_text())
    run_nonce = secrets.token_hex(6)  # a fresh run: never replay packets cached under an older skill library

    def run_arm(task: dict, library_on: bool) -> dict:
        guidance = lab.skills_prompt(ws, task["text"]) if library_on else ""
        from .team import Strategy
        extra = f"\n\nLearned guidance (approved skills):\n{guidance}" if guidance else ""
        proposer = Strategy(OpenCodeProposer(_agent(config), args.model, p["timeout_s"]), "minimal", extra)
        arm = "on" if library_on else "off"
        result = run_task(ws, text=task["text"], scope=task.get("scope"), proposer=proposer, commands=task.get("commands"),
                          intent=f"eval/{task['task_id']}/{arm}/{run_nonce}")
        passed = result["status"] == "PUBLISHED"
        return {"tests_passed": passed, "review_outcome": "ACCEPTED" if passed else "REJECTED",
                "skill_used": library_on and bool(guidance), "cost": 1.0}
    return lab.evaluate_library(ws, tasks, run_arm)


def _trace(ws: Workspace) -> dict:
    """Model calls by role and model, wall time, and the highest number running at the same moment."""
    path = ws.root / "trace.jsonl"
    calls = [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []
    by: dict[str, dict] = {}
    for c in calls:
        key = f"{c['role']}|{c['model']}"
        row = by.setdefault(key, {"role": c["role"], "model": c["model"], "calls": 0, "failed": 0, "seconds": 0.0})
        row["calls"] += 1
        row["failed"] += 0 if c["ok"] else 1
        row["seconds"] = round(row["seconds"] + c["end"] - c["start"], 1)
    edges = sorted([(c["start"], 1) for c in calls] + [(c["end"], -1) for c in calls])
    live = peak = 0
    for _, d in edges:
        live += d
        peak = max(peak, live)
    span = round(max((c["end"] for c in calls), default=0) - min((c["start"] for c in calls), default=0), 1)
    return {"calls": len(calls), "peak_concurrent": peak, "wall_seconds": span,
            "by_role_and_model": sorted(by.values(), key=lambda r: (r["role"], r["model"]))}


def stop_on_signals() -> None:
    """Turn SIGTERM and SIGHUP into SystemExit and restore Ctrl-C (a shell's background job ignores SIGINT), so
    `finally` blocks run and kill the model CLI's process group instead of leaving it running and spending tokens."""
    import signal

    def stop(signum, _frame):
        raise SystemExit(128 + signum)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    signal.signal(signal.SIGINT, signal.default_int_handler)


def main(argv: list[str] | None = None) -> int:
    stop_on_signals()
    parser = argparse.ArgumentParser(prog="forgeproof", description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    init = sub.add_parser("init", help="create forgeproof state (keys, config) inside this repository's .git directory")
    init.add_argument("--command", action="append", default=[], help="a verification command (repeatable)")
    init.add_argument("--scope", action="append", default=[], help="default allowed path/dir//glob (repeatable)")
    init.add_argument("--protect", action="append", default=[], help="paths a patch may never touch")
    init.add_argument("--force", action="store_true")
    init.add_argument("--diagnostic-command", help="runs one model-written test; {test} = fp_diag/<file>, {name} = stem")
    init.add_argument("--diagnostic-style", help="tells test-writing roles the test format (default: Python scripts)")
    init.add_argument("--diagnostic-timeout", type=int, help="seconds per model-written test run (default 60)")
    run = sub.add_parser("run", help="propose, build, verify and decide one task")
    run.add_argument("--task", required=True, help="what to change")
    run.add_argument("--scope", action="append", default=[], help="override the allowed paths for this task")
    run.add_argument("--patch", help="use this patch file instead of a model proposer")
    run.add_argument("--intent", help="repeat the same intent to resume or replay")
    run.add_argument("--harness", action="store_true", help="run with the approved Harness² release")
    team = sub.add_parser("team", help="several independent proposers, cross-testing, selection and review")
    team.add_argument("--task", required=True)
    team.add_argument("--scope", action="append", default=[])
    team.add_argument("--mode", choices=("standard", "high", "extreme"), default="high")
    team.add_argument("--candidates", type=int, default=3)
    team.add_argument("--models", default="claude-agent/haiku,claude-agent/sonnet,claude-agent/opus",
                      help="comma list; candidate i uses model i (cycled)")
    team.add_argument("--reviewer-model", default="claude-agent/fable", help="must differ from every candidate model")
    team.add_argument("--waves", type=int, default=2, help="extreme mode challenge waves")
    team.add_argument("--always-challenge", action="store_true",
                      help="extreme mode: run the waves even when the reviewer accepted and every validated test passes")
    team.add_argument("--check", action="append", default=[], help="override the configured checks for this task")
    team.add_argument("--breaker-model", default="claude-agent/sonnet",
                      help="model for the breakers that attack each candidate")
    team.add_argument("--no-breakers", action="store_true")
    team.add_argument("--diagnostic-model", help="model for the diagnostic test author (default: the last --models entry)")
    team.add_argument("--critic-model", default="claude-agent/sonnet",
                      help="model for the test critic that marks generated tests VALID or INVALID")
    team.add_argument("--no-critic", action="store_true")
    team.add_argument("--selector-model", help="model for the selector (default: --reviewer-model)")
    team.add_argument("--challenger-model", help="extreme-mode challenger model (default: the last --models entry)")
    team.add_argument("--max-repairs", type=int, default=3, help="cap on repair runs per team (one per candidate)")
    team.add_argument("--no-repair", action="store_true", help="skip the repair round")
    team.add_argument("--no-polish", action="store_true", help="skip the polish round (robustness and code quality) on the winner")
    team.add_argument("--no-diagnostics", action="store_true")
    team.add_argument("--no-review", action="store_true")
    team.add_argument("--intent")
    team.add_argument("--harness", action="store_true", help="every proposer runs with the approved Harness² release")
    lab = sub.add_parser("lab", help="Harness2-style learning: trajectories, skills, library on/off evaluation")
    ls = lab.add_subparsers(dest="lab_op", required=True)
    lp = ls.add_parser("propose", help="the editor agent proposes a skill from recorded trajectories")
    lp.add_argument("--model", default="claude-agent/sonnet")
    la = ls.add_parser("approve", help="approve a pending skill (the reviewer must not be a proposer)")
    la.add_argument("skill_id")
    la.add_argument("--reviewer", required=True)
    lr = ls.add_parser("revoke")
    lr.add_argument("skill_id")
    ls.add_parser("list", help="trajectories count, pending and approved skills")
    le = ls.add_parser("eval", help="run every task with the library off and on, then compare")
    le.add_argument("--tasks", required=True, help="JSON list of {task_id, family_id, text, scope, commands}")
    le.add_argument("--model", default="claude-agent/haiku")
    h2 = sub.add_parser("h2", help="upstream Harness² harness learning (ADR 0017): lab, run, approve, show, revoke")
    hs = h2.add_subparsers(dest="h2_op", required=True)
    hl = hs.add_parser("lab", help="run Harness² task streams; adopted harnesses land in a pending library")
    hl.add_argument("--tasks", required=True, help="task-set JSON (see forgeproof/h2/adapter.py)")
    hl.add_argument("--out", required=True, help="output directory (library, runs, audit)")
    hl.add_argument("--k", type=int, default=1, help="Harness² improvement budget per task")
    hl.add_argument("--mode", choices=("parallel", "sequential"), default="parallel")
    hl.add_argument("--solver-model", default="claude-agent/haiku")
    hl.add_argument("--improver-model", default="claude-agent/haiku")
    hl.add_argument("--library-off", action="store_true", help="matched arm: no library carried between tasks")
    hr = hs.add_parser("run", help="one live Harness² step on a task here, then the signed pipeline")
    hr.add_argument("--task", required=True)
    hr.add_argument("--scope", action="append", default=[])
    hr.add_argument("--k-max", type=int, default=3, help="escalate to this k once when k=1 fails the owner checks")
    hr.add_argument("--budget-s", type=int, default=3600, help="wall-time budget; escalation needs half of it left")
    hr.add_argument("--solver-model", default="claude-agent/haiku")
    hr.add_argument("--improver-model", default="claude-agent/haiku")
    hr.add_argument("--intent")
    ha = hs.add_parser("approve", help="sign a harness tree (e.g. a library entry's harness/) as the release")
    ha.add_argument("tree")
    ha.add_argument("--reviewer", required=True)
    ha.add_argument("--allow-code", action="store_true", help="also approve new or changed scripts and plugins")
    hs.add_parser("show", help="the approved release")
    hs.add_parser("revoke", help="remove the approved release")
    sub.add_parser("trace", help="summarize every model call recorded for this repository")
    sub.add_parser("setup-opencode", help="install the forgeproof-worker OpenCode agent that every role runs as")
    status = sub.add_parser("status", help="list tasks and decisions")
    verify = sub.add_parser("verify", help="verify a packet directory")
    verify.add_argument("packet")
    verify.add_argument("--rerun", action="store_true", help="also rerun the checks")
    apply = sub.add_parser("apply", help="apply a verified, published packet to the working tree")
    apply.add_argument("packet")
    args = parser.parse_args(argv)
    if args.op == "setup-opencode":  # needs no repository
        from .proposer import install_worker_agent
        print(install_worker_agent())
        return 0
    if args.op == "h2" and args.h2_op == "lab":  # works on task sets, not on this repository
        _print(_h2(None, args))
        return 0
    try:
        ws = _workspace()
        os.environ.setdefault("FORGEPROOF_TRACE", str(ws.root / "trace.jsonl"))
        if args.op == "init":
            ws.init(commands=args.command, scope=args.scope, protected=args.protect, force=args.force,
                    diagnostics={"diagnostic_command": args.diagnostic_command, "diagnostic_style": args.diagnostic_style,
                                 "diagnostic_timeout_s": args.diagnostic_timeout})
            _print({"initialized": str(ws.root), "next": "forgeproof run --task '...'"})
        elif args.op == "run":
            config = ws.config()
            if args.patch:
                proposer = StaticProposer(Path(args.patch).read_bytes())
            else:
                p = config["proposer"]
                proposer = OpenCodeProposer(_agent(config), p["model"], p["timeout_s"], harness=_harness(ws, args))
            result = run_task(ws, text=args.task, scope=args.scope or None, proposer=proposer, intent=args.intent)
            _print(result)
            return 0 if result["status"] == "PUBLISHED" else 3
        elif args.op == "team":
            _print(_team(ws, args))
        elif args.op == "h2":
            _print(_h2(ws, args))
        elif args.op == "trace":
            _print(_trace(ws))
        elif args.op == "lab":
            _print(_lab(ws, args))
        elif args.op == "status":
            ws.require()
            rows = []
            for packet in sorted(ws.packets.glob("*/decision.json")):
                d = json.loads(packet.read_text())["body"]
                rows.append({"task": d["task"], "status": d["status"], "reason": d["reason"], "packet": str(packet.parent)})
            _print(rows)
        elif args.op == "verify":
            _print(verify_packet(ws, Path(args.packet).resolve(), rerun=args.rerun))
        elif args.op == "apply":
            _print(apply_packet(ws, Path(args.packet).resolve()))
        return 0
    except LocalError as error:
        _print({"ok": False, "code": error.code, "error": str(error)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
