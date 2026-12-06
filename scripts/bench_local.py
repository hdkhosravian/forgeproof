"""Run a local-mode benchmark set on real model routes and score the delivered code with hidden tests.

    python scripts/bench_local.py --set hard --self-check
    python scripts/bench_local.py --set hard --work /tmp/bench-hard --phase all
    python scripts/bench_local.py --set hard --work /tmp/bench-hard --phase team --tasks bignum

The work directory gets a fresh git repository copied from benchmarks/<set>/repo. Hidden tests and references are
never copied into it, so no role can read them. Results are appended to <work>/results.json; the model-call trace is
in <work>/repo/.git/forgeproof/trace.jsonl (see `forgeproof trace`).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forgeproof.local import lab  # noqa: E402
from forgeproof.local.cli import _team  # noqa: E402
from forgeproof.local.common import LocalError, apply_patch, export  # noqa: E402
from forgeproof.local.engine import run_task  # noqa: E402
from forgeproof.local.proposer import OpenCodeProposer  # noqa: E402
from forgeproof.local.team import Strategy  # noqa: E402
from forgeproof.local.workspace import Workspace  # noqa: E402

MODELS = "claude-agent/haiku,claude-agent/sonnet,claude-agent/opus"


def score(bench: Path, repo: Path, base: str, patch: bytes | None, task: dict, ref: bool = False) -> tuple[int, int]:
    """Apply `patch` (or the reference files) to an export of `base` and run the hidden tests. Returns (passed, total);
    total is -1 when the patch does not apply."""
    with tempfile.TemporaryDirectory() as raw:
        tree = Path(raw) / "t"
        tree.mkdir()
        export(repo, base, tree)
        if ref:
            for name in task["ref"]:
                shutil.copyfile(bench / "ref" / name, tree / "src" / name)
        elif patch:
            try:
                apply_patch(patch, tree)
            except LocalError:
                return 0, -1
        out = subprocess.run([sys.executable, str(bench / "hidden" / f"test_{task['id']}.py")], capture_output=True,
                             text=True, timeout=300, env={"PATH": os.environ["PATH"], "SRC": str(tree / "src")}).stderr
    ran = re.search(r"Ran (\d+) tests?", out)
    if not ran:
        return 0, 1  # import error or crash before any test ran
    bad = sum(int(x) for x in re.findall(r"(?:failures|errors)=(\d+)", out))
    return int(ran.group(1)) - bad, int(ran.group(1))


def request(kind: str, task: dict) -> str:
    what, test = task["what"], f"tests/test_{task['id']}.py"
    if kind == "implement":
        return (f"{what} is a stub that raises NotImplementedError. Implement it from scratch so it follows its docstring "
                f"exactly. {test} only checks a few basic cases; the docstring is the complete specification, so handle "
                f"every rule it states.")
    return (f"{what} does not behave as its docstring says. Fix it so it follows its docstring exactly. {test} only "
            f"checks a few basic cases; the docstring is the complete specification.")


class Bench:
    def __init__(self, name: str, work: Path):
        self.bench = ROOT / "benchmarks" / name
        self.spec = json.loads((self.bench / "tasks.json").read_text())
        self.tasks = {t["id"]: t for t in self.spec["tasks"]}
        self.work, self.repo = work, work / "repo"
        self.out = work / "results.json"

    def setup(self) -> None:
        if not self.repo.exists():
            shutil.copytree(self.bench / "repo", self.repo)
            for cmd in (["git", "init", "-q", "-b", "main"], ["git", "add", "-A"],
                        ["git", "-c", "user.name=bench", "-c", "user.email=bench@localhost", "commit", "-qm", "base"]):
                subprocess.run(cmd, cwd=self.repo, check=True)
            subprocess.run([sys.executable, "-c", "from forgeproof.local.cli import main; raise SystemExit(main())", "init", "--command", "true", "--scope", "src/",
                            "--protect", "tests/"], cwd=self.repo, check=True, capture_output=True,
                           env={**os.environ, "PYTHONPATH": str(ROOT)})
            config = self.repo / ".git" / "forgeproof" / "config.json"
            config.write_text(json.dumps({**json.loads(config.read_text()), "require_baseline_failure": True}, indent=2))
        self.ws = Workspace(self.repo)
        os.environ["FORGEPROOF_TRACE"] = str(self.ws.root / "trace.jsonl")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True,
                                   check=True).stdout.strip()
        self.results = json.loads(self.out.read_text()) if self.out.exists() else {"singles": [], "teams": [], "events": []}

    def save(self) -> None:
        self.out.write_text(json.dumps(self.results, indent=1))

    def patch(self, packet) -> bytes:
        path = Path(packet) / "patch.diff" if packet else None
        return path.read_bytes() if path and path.exists() else b""

    def single(self, tid: str, label: str, model: str, library: bool, tag: str) -> None:
        text = request(self.spec["kind"], self.tasks[tid])
        guidance = lab.skills_prompt(self.ws, text) if library else ""
        extra = f"\n\nLearned guidance (approved skills):\n{guidance}" if guidance else ""
        proposer = Strategy(OpenCodeProposer("forgeproof", model, 900), "minimal", extra)
        try:
            r = run_task(self.ws, text=text, scope=["src/"], proposer=proposer,
                         commands=[f"python3 tests/test_{tid}.py"], intent=f"bench/{tag}/{tid}/{label}")
            packet, status = r["packet"], r["status"]
        except LocalError as error:
            packet, status = None, f"ERROR {error}"
        hidden = score(self.bench, self.repo, self.base, self.patch(packet), self.tasks[tid]) if packet else (0, 0)
        self.results["singles"].append({"task": tid, "arm": label, "model": model, "library": bool(guidance),
                                        "status": status, "hidden": hidden})
        self.save()
        log(f"single {label} {tid}: {status} hidden {hidden}")

    def team(self, tid: str, mode: str, tag: str, breakers: bool = True) -> None:
        text = request(self.spec["kind"], self.tasks[tid])
        ns = argparse.Namespace(task=text, scope=["src/"], mode=mode, candidates=3, models=MODELS,
                                reviewer_model="claude-agent/fable", breaker_model="claude-agent/sonnet",
                                no_breakers=not breakers, waves=2, check=[f"python3 tests/test_{tid}.py"],
                                no_diagnostics=False, no_review=False, intent=f"bench/{tag}/{tid}/{mode}")
        try:
            s = _team(self.ws, ns)
        except LocalError as error:
            self.results["events"].append({"team_error": f"{tid} {mode}: {error}"})
            self.save()
            log(f"TEAM ERROR {tid}: {error}")
            return
        cands = {lab_: {"status": c["status"], "family": c["family"],
                        **{k: c["metrics"].get(k) for k in ("diag_fail", "break_fail", "patch_lines")},
                        "hidden": score(self.bench, self.repo, self.base, self.patch(c["packet"]), self.tasks[tid])
                        if c["packet"] else (0, 0)}
                 for lab_, c in s["candidates"].items()}
        win = s["winner"]
        row = {"task": tid, "mode": mode, "tag": tag, "status": s["status"], "winner": win,
               "winner_hidden": cands[win]["hidden"] if win else None,
               "review": s["review"] and s["review"]["verdict"], "diagnostics": s["diagnostics"],
               "candidates": cands, "extreme": s["extreme"] and {"status": s["extreme"]["status"],
                                                                 "waves": s["extreme"]["waves"]}}
        self.results["teams"].append(row)
        self.save()
        log(f"team {mode} {tid}: {s['status']} winner {win} hidden {row['winner_hidden']} "
            f"candidates {({k: tuple(v['hidden']) for k, v in cands.items()})}")

    def learn(self) -> None:
        try:
            e = lab.propose_skill(self.ws, lab.OpenCodeEditor("forgeproof", "claude-agent/sonnet"),
                                  editor_id="claude-agent/sonnet")
            lab.approve_skill(self.ws, e["skill"]["skill_id"], "bench-owner")
            self.results["events"].append({"skill": e["skill"]["skill_id"], "trigger": e["skill"]["trigger_pattern"]})
            log(f"skill approved {e['skill']['skill_id']}")
        except LocalError as error:
            self.results["events"].append({"learn_error": str(error)})
            log(f"LEARN ERROR {error}")
        self.save()


def log(message: str) -> None:
    print(time.strftime("[%H:%M:%S]"), message, flush=True)


def self_check(name: str) -> int:
    """Every reference must pass all hidden tests, and every starting module must fail at least one of them."""
    bench = ROOT / "benchmarks" / name
    bad = 0
    with tempfile.TemporaryDirectory() as raw:
        repo = Path(raw) / "repo"
        shutil.copytree(bench / "repo", repo)
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "user.name=b", "-c", "user.email=b@localhost", "commit", "-qm", "base"]):
            subprocess.run(cmd, cwd=repo, check=True)
        for task in json.loads((bench / "tasks.json").read_text())["tasks"]:
            ref = score(bench, repo, "HEAD", None, task, ref=True)
            start = score(bench, repo, "HEAD", None, task)
            ok = ref[0] == ref[1] > 0 and start[0] < start[1]
            bad += not ok
            print(f"{task['id']:10s} reference {ref[0]}/{ref[1]}  start {start[0]}/{start[1]}  {'ok' if ok else 'BAD'}")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", required=True, choices=("medium", "hard"))
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--work", type=Path)
    ap.add_argument("--phase", default="all", choices=("all", "train", "learn", "held", "team", "single"))
    ap.add_argument("--tasks", default="", help="comma-separated task ids for --phase team or single")
    ap.add_argument("--no-breakers", action="store_true")
    args = ap.parse_args()
    if args.self_check:
        return self_check(args.set)
    if not args.work:
        ap.error("--work is required")
    b = Bench(args.set, args.work.resolve())
    b.work.mkdir(parents=True, exist_ok=True)
    b.setup()
    phase = lambda p: p in (args.phase, "all") and args.phase in (p, "all")  # noqa: E731
    train = [t["id"] for t in b.spec["tasks"] if t["phase"] == "train"]
    held = [t["id"] for t in b.spec["tasks"] if t["phase"] == "held"]
    picked = [t for t in args.tasks.split(",") if t]
    if phase("train"):
        for tid in train:
            b.single(tid, "single-haiku", "claude-agent/haiku", False, "train")
            b.team(tid, "high", "train", not args.no_breakers)
    if phase("learn"):
        b.learn()
    if phase("held"):
        for tid in held:
            b.single(tid, "single-haiku-off", "claude-agent/haiku", False, "held")
            b.single(tid, "single-haiku-on", "claude-agent/haiku", True, "held")
            b.team(tid, "high", "held", not args.no_breakers)
        b.team(held[0], "extreme", "held", not args.no_breakers)
    for tid in picked if args.phase == "team" else []:
        b.team(tid, "high", "pick", not args.no_breakers)
    for tid in picked if args.phase == "single" else []:
        b.single(tid, "single-haiku", "claude-agent/haiku", False, "pick")
    log(f"phase done: {args.phase}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
