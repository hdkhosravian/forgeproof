"""Run a local-mode benchmark set on real model routes and score the delivered code (hidden tests and a 0-100 quality
score from hidden audit suites).

    python scripts/bench_local.py --set expert --self-check
    python scripts/bench_local.py --set expert --work /tmp/bench-expert --phase all
    python scripts/bench_local.py --set hard --work /tmp/bench-hard --phase team --tasks bignum
    python scripts/bench_local.py --set expert --work /tmp/bench-expert --report

Every proposer (team candidates, singles, the extreme challenger, both lab evaluation arms) is claude-agent/haiku.
Support roles use other models: diagnostic author opus, breakers and the test critic sonnet, selector and reviewer
fable, lab editor sonnet. Phase `all` runs: train (single and high team per task), learn (skill proposal, a refused
self-approval, owner approval), held (singles with skills off and on, high teams with repair, one extreme team) and
eval (paired library-off/on runs), then prints and saves a run summary (<work>/summary.json).

The work directory gets a fresh git repository copied from benchmarks/<set>/repo. Hidden tests, audit suites and
references are never copied into it, so no role can read them. Results are appended to <work>/results.json; the
model-call trace is in <work>/repo/.git/forgeproof/trace.jsonl (see `forgeproof trace`).
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forgeproof.local import lab  # noqa: E402
from forgeproof.local.cli import _team, _trace  # noqa: E402
from forgeproof.local.common import LocalError, apply_patch, export  # noqa: E402
from forgeproof.local.engine import run_task, verify_packet  # noqa: E402
from forgeproof.local.proposer import OpenCodeProposer, install_worker_agent  # noqa: E402
from forgeproof.local.team import Strategy  # noqa: E402
from forgeproof.local.workspace import Workspace  # noqa: E402

PROPOSER = "claude-agent/haiku"
AGENT = "forgeproof-worker"
SAVE_LOCK = threading.Lock()


def fan(jobs, width: int) -> None:
    """Run zero-argument jobs with at most `width` at once; re-raise the first error after all finish."""
    with ThreadPoolExecutor(max_workers=max(1, width)) as pool:
        for future in [pool.submit(job) for job in jobs]:
            future.result()
ROLES = {"diagnostic_model": "claude-agent/opus", "breaker_model": "claude-agent/sonnet",
         "critic_model": "claude-agent/sonnet", "selector_model": "claude-agent/fable",
         "reviewer_model": "claude-agent/fable", "challenger_model": PROPOSER}
EDITOR = "claude-agent/sonnet"


WEIGHTS = {"hidden": 25, "rules": 40, "errors": 15, "robust": 10, "static": 10}
DYNAMIC = {"eval", "exec", "compile", "__import__"}


@contextlib.contextmanager
def _tree(bench: Path, repo: Path, base: str, patch: bytes | None, task: dict, ref: bool = False):
    """An export of `base` with `patch` (or the reference files) applied; yields None when the patch does not apply."""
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
                tree = None
        yield tree


def _hidden(bench: Path, tree: Path, task: dict) -> tuple[int, int]:
    out = subprocess.run([sys.executable, str(bench / "hidden" / f"test_{task['id']}.py")], capture_output=True,
                         text=True, timeout=300, cwd=tree, env={"PATH": os.environ["PATH"], "SRC": str(tree / "src")}).stderr
    ran = re.search(r"Ran (\d+) tests?", out)
    if not ran:
        return 0, 1  # import error or crash before any test ran
    bad = sum(int(x) for x in re.findall(r"(?:failures|errors)=(\d+)", out))
    return int(ran.group(1)) - bad, int(ran.group(1))


def score(bench: Path, repo: Path, base: str, patch: bytes | None, task: dict, ref: bool = False) -> tuple[int, int]:
    """Apply `patch` (or the reference files) to an export of `base` and run the hidden tests. Returns (passed, total);
    total is -1 when the patch does not apply."""
    with _tree(bench, repo, base, patch, task, ref) as tree:
        return _hidden(bench, tree, task) if tree else (0, -1)


def _audit(bench: Path, tree: Path, task: dict) -> dict:
    script = bench / "audit" / f"audit_{task['id']}.py"
    if not script.exists():
        return {"missing": True}
    try:
        done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=600, cwd=tree,
                              env={"PATH": os.environ["PATH"], "SRC": str(tree / "src"), "PYTHONHASHSEED": "0"})
    except subprocess.TimeoutExpired:
        return {"error": "audit timed out"}
    lines = [ln for ln in done.stdout.splitlines() if ln.startswith("AUDIT_RESULT ")]
    if not lines:
        return {"error": (done.stderr.strip().splitlines() or [f"exit {done.returncode}"])[-1][:300]}
    return json.loads(lines[-1].removeprefix("AUDIT_RESULT "))


def _static(tree: Path, patch: bytes | None, task: dict) -> dict[str, bool]:
    """Generic checks: the patch leaves tests alone, no dynamic code execution or non-stdlib imports, and no float where
    the task bans it (`"no_float": true` in tasks.json)."""
    touched = re.findall(rb"^diff --git a/(\S+) b/", patch or b"", re.M)
    local = {p.stem for p in (tree / "src").glob("*.py")}
    names: set[str] = set()
    imports: set[str] = set()
    floats = False
    for name in task["ref"]:
        try:
            parsed = ast.parse((tree / "src" / name).read_text())
        except (OSError, SyntaxError, ValueError):
            return {"only_src_changed": False, "no_dynamic_code": False, "stdlib_only": False}
        for node in ast.walk(parsed):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imports.add(node.module.split(".")[0])
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                floats = True
    out = {"only_src_changed": all(t.startswith(b"src/") for t in touched),
           "no_dynamic_code": not names & DYNAMIC,
           "stdlib_only": all(m in sys.stdlib_module_names or m in local for m in imports)}
    if task.get("no_float"):
        out["no_float"] = "float" not in names and not floats
    return out


def quality(bench: Path, repo: Path, base: str, patch: bytes | None, task: dict, ref: bool = False) -> dict:
    """0-100 quality score: hidden tests 25, audit rules 40, error contract 15, robustness 10, static checks 10.
    Each part is a pass fraction; a rule with any counterexample fails as a whole. A part with no checks is left out
    and the weights of the others are rescaled. A patch that does not apply scores 0."""
    with _tree(bench, repo, base, patch, task, ref) as tree:
        if tree is None:
            return {"score": 0.0, "hidden": [0, -1], "note": "patch does not apply"}
        hidden = _hidden(bench, tree, task)
        audit = _audit(bench, tree, task)
        static = _static(tree, patch, task)
    parts = {"hidden": hidden[0] / hidden[1] if hidden[1] > 0 else 0.0, "static": sum(static.values()) / len(static)}
    for group in ("rules", "errors", "robust"):
        checks = audit.get(group) or {}
        if checks:
            parts[group] = sum(map(bool, checks.values())) / len(checks)
        elif "error" in audit:
            parts[group] = 0.0
    total = sum(WEIGHTS[k] * v for k, v in parts.items()) * 100 / sum(WEIGHTS[k] for k in parts)
    failed = sorted(f"{g}.{n}" for g in ("rules", "errors", "robust") for n, ok in (audit.get(g) or {}).items() if not ok)
    failed += sorted(f"static.{n}" for n, ok in static.items() if not ok)
    return {"score": round(total, 1), "hidden": list(hidden), "parts": {k: round(v, 3) for k, v in parts.items()},
            "failed": failed, "notes": audit.get("notes", {}), **({"audit_error": audit["error"]} if "error" in audit else {}),
            **({"audit_missing": True} if audit.get("missing") else {})}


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
        self.parallel = 1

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
        install_worker_agent()
        self.ws = Workspace(self.repo)
        os.environ["FORGEPROOF_TRACE"] = str(self.ws.root / "trace.jsonl")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True,
                                   check=True).stdout.strip()
        self.results = json.loads(self.out.read_text()) if self.out.exists() else {"singles": [], "teams": [], "events": []}

    def save(self) -> None:
        with SAVE_LOCK:  # tasks run in parallel threads
            self.out.write_text(json.dumps(self.results, indent=1))

    def patch(self, packet) -> bytes:
        path = Path(packet) / "patch.diff" if packet else None
        return path.read_bytes() if path and path.exists() else b""

    def single(self, tid: str, label: str, model: str, library: bool, tag: str) -> dict:
        text = request(self.spec["kind"], self.tasks[tid])
        guidance = lab.skills_prompt(self.ws, text) if library else ""
        extra = f"\n\nLearned guidance (approved skills):\n{guidance}" if guidance else ""
        proposer = Strategy(OpenCodeProposer(AGENT, model, 900), "minimal", extra)
        try:
            r = run_task(self.ws, text=text, scope=["src/"], proposer=proposer,
                         commands=[f"python3 tests/test_{tid}.py"], intent=f"bench/{tag}/{tid}/{label}")
            packet, status = r["packet"], r["status"]
        except LocalError as error:
            packet, status = None, f"ERROR {error}"
        q = self.quality(tid, packet)
        row = {"task": tid, "arm": label, "model": model, "library": bool(guidance), "status": status,
               "hidden": q["hidden"], "quality": q}
        self.results["singles"].append(row)
        self.save()
        log(f"single {label} {tid}: {status} hidden {q['hidden']} quality {q['score']}")
        return row

    def quality(self, tid: str, packet) -> dict:
        if not packet:
            return {"score": 0.0, "hidden": [0, 0], "note": "no packet"}
        return quality(self.bench, self.repo, self.base, self.patch(packet), self.tasks[tid])

    def team(self, tid: str, mode: str, tag: str, breakers: bool = True) -> None:
        text = request(self.spec["kind"], self.tasks[tid])
        ns = argparse.Namespace(task=text, scope=["src/"], mode=mode, candidates=3, models=PROPOSER, **ROLES,
                                no_breakers=not breakers, no_critic=False, no_repair=False, max_repairs=3, waves=2,
                                check=[f"python3 tests/test_{tid}.py"], no_diagnostics=False, no_review=False,
                                intent=f"bench/{tag}/{tid}/{mode}")
        try:
            s = _team(self.ws, ns)
        except LocalError as error:
            self.results["events"].append({"team_error": f"{tid} {mode}: {error}"})
            self.save()
            log(f"TEAM ERROR {tid}: {error}")
            return
        cands = {}
        for lab_, c in s["candidates"].items():
            q = self.quality(tid, c["packet"])
            cands[lab_] = {"status": c["status"], "family": c["family"], "repaired": bool(c.get("repaired_from")),
                           **{k: c["metrics"].get(k) for k in ("diag_fail", "break_fail", "evidence_fail", "patch_lines")},
                           "hidden": q["hidden"], "quality": q}
        win = s["winner"]
        d = s["diagnostics"]
        row = {"task": tid, "mode": mode, "tag": tag, "status": s["status"], "winner": win,
               "winner_hidden": cands[win]["hidden"] if win else None,
               "winner_quality": cands[win]["quality"]["score"] if win else None,
               "review": s["review"] and s["review"]["verdict"],
               "diagnostics": {k: d[k] for k in ("tests", "breaker_tests", "validated", "suspect", "invalid",
                                                 "shared_faults")},
               "critic": {t: v["verdict"] for t, v in d["critic"].items()}, "repairs": s["repairs"],
               "candidates": cands, "extreme": s["extreme"] and {"status": s["extreme"]["status"],
                                                                 "waves": s["extreme"]["waves"]}}
        self.results["teams"].append(row)
        self.save()
        log(f"team {mode} {tid}: {s['status']} winner {win} quality {row['winner_quality']} repairs "
            f"{[(r['label'], r['before'], r['after'], r['replaced']) for r in s['repairs']]} "
            f"candidates {({k: v['quality']['score'] for k, v in cands.items()})}")

    def learn(self) -> None:
        try:
            e = lab.propose_skill(self.ws, lab.OpenCodeEditor(AGENT, EDITOR), editor_id=EDITOR)
        except LocalError as error:
            self.results["events"].append({"learn_error": str(error)})
            log(f"LEARN ERROR {error}")
            self.save()
            return
        skill = e["skill"]["skill_id"]
        try:  # the editor approving its own proposal must be refused
            lab.approve_skill(self.ws, skill, EDITOR)
            self.results["events"].append({"self_approval": "ACCEPTED (unexpected)", "skill": skill})
            log("SELF-APPROVAL WAS ACCEPTED (unexpected)")
        except LocalError as error:
            self.results["events"].append({"self_approval": f"refused: {error.code}", "skill": skill})
            log(f"self-approval refused: {error.code}")
        try:
            lab.approve_skill(self.ws, skill, "bench-owner")
            self.results["events"].append({"skill": skill, "trigger": e["skill"]["trigger_pattern"]})
            log(f"skill approved {skill}")
        except LocalError as error:
            self.results["events"].append({"learn_error": str(error)})
            log(f"LEARN ERROR {error}")
        self.save()

    def evaluate(self, tids: list[str]) -> None:
        """lab.evaluate_library with paired haiku singles (library off, then on). A run counts as passed only when it
        published AND passed every hidden test."""
        nonce = time.strftime("%Y%m%d%H%M%S")

        def run_arm(task: dict, library_on: bool) -> dict:
            row = self.single(task["task_id"], f"eval-{'on' if library_on else 'off'}", PROPOSER, library_on,
                              f"eval-{nonce}")
            passed = row["status"] == "PUBLISHED" and row["hidden"][0] == row["hidden"][1] > 0
            return {"tests_passed": passed, "review_outcome": "ACCEPTED" if passed else "REJECTED",
                    "skill_used": row["library"], "cost": 1.0}
        tasks = [{"task_id": t, "family_id": t} for t in tids]
        done: dict = {}

        def fill(task: dict, library_on: bool) -> None:
            done[(task["task_id"], library_on)] = run_arm(task, library_on)
        fan([lambda t=t, on=on: fill(t, on) for t in tasks for on in (False, True)], self.parallel)
        out = lab.evaluate_library(self.ws, tasks, lambda task, library_on: done[(task["task_id"], library_on)])
        self.results["events"].append({"evaluate_library": {k: out.get(k) for k in ("promote", "reason", "rows")}})
        self.save()
        log(f"evaluate_library: promote {out.get('promote')} ({out.get('reason')})")

    def summary(self) -> dict:
        """Model calls per role and model, packet verification, and whether every role ran."""
        trace = _trace(self.ws)
        packets = sorted(p for p in self.ws.packets.glob("*") if (p / "contract.json").exists())
        verified = 0
        for packet in packets:
            try:
                verified += bool(verify_packet(self.ws, packet).get("ok"))
            except LocalError:
                pass
        per_role: dict[str, int] = {}
        for row in trace["by_role_and_model"]:
            per_role[row["role"]] = per_role.get(row["role"], 0) + row["calls"]
        expected = ("proposer", "diagnostic_author", "breaker", "test_critic", "selector", "reviewer", "editor")
        out = {"trace": trace, "packets": len(packets), "packets_verified": verified, "calls_per_role": per_role,
               "roles_not_seen": [r for r in expected if not per_role.get(r)],
               "events": self.results["events"], "report": report(self.results)}
        (self.work / "summary.json").write_text(json.dumps(out, indent=1))
        return out


def log(message: str) -> None:
    print(time.strftime("[%H:%M:%S]"), message, flush=True)


def self_check(name: str, only: list[str] | None = None) -> int:
    """Every reference must pass all hidden tests and score 100 on the quality score (its audit must exist), and every
    starting module must fail at least one hidden test."""
    bench = ROOT / "benchmarks" / name
    bad = 0
    with tempfile.TemporaryDirectory() as raw:
        repo = Path(raw) / "repo"
        shutil.copytree(bench / "repo", repo)
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "user.name=b", "-c", "user.email=b@localhost", "commit", "-qm", "base"]):
            subprocess.run(cmd, cwd=repo, check=True)
        for task in json.loads((bench / "tasks.json").read_text())["tasks"]:
            if only and task["id"] not in only:
                continue
            q = quality(bench, repo, "HEAD", None, task, ref=True)
            ref, start = q["hidden"], score(bench, repo, "HEAD", None, task)
            ok = ref[0] == ref[1] > 0 and start[0] < start[1] and q["score"] == 100 and not q.get("audit_missing")
            bad += not ok
            print(f"{task['id']:10s} reference {ref[0]}/{ref[1]} quality {q['score']}  start {start[0]}/{start[1]}  "
                  f"{'ok' if ok else 'BAD'}{'' if ok else ' ' + json.dumps({k: q.get(k) for k in ('failed', 'notes', 'audit_error', 'audit_missing')})}")
    return 1 if bad else 0


def report(results: dict) -> dict:
    """Mean and minimum quality score per arm: each single arm, and each team mode's delivered winner (no winner = 0)."""
    arms: dict[str, list[float]] = {}
    for r in results.get("singles", []):
        arms.setdefault(r["arm"], []).append((r.get("quality") or {}).get("score", 0.0))
    for t in results.get("teams", []):
        arms.setdefault(f"team-{t['mode']}-{t['tag']}", []).append(t.get("winner_quality") or 0.0)
    return {arm: {"n": len(v), "mean": round(sum(v) / len(v), 1), "min": min(v)} for arm, v in sorted(arms.items())}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", required=True, choices=("medium", "hard", "expert"))
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--report", action="store_true", help="print per-arm mean and minimum quality from <work>/results.json")
    ap.add_argument("--work", type=Path)
    ap.add_argument("--phase", default="all", choices=("all", "train", "learn", "held", "eval", "team", "single"))
    ap.add_argument("--tasks", default="", help="comma-separated task ids for --phase team or single, or to limit --self-check")
    ap.add_argument("--no-breakers", action="store_true")
    ap.add_argument("--parallel", type=int, default=3,
                    help="benchmark jobs (singles and teams) run at once; each team runs 3 candidates in parallel itself")
    args = ap.parse_args()
    if args.self_check:
        return self_check(args.set, [t for t in args.tasks.split(",") if t])
    if not args.work:
        ap.error("--work is required")
    if args.report:
        rows = report(json.loads((args.work / "results.json").read_text()))
        print(f"{'arm':28s} {'n':>3s} {'mean':>6s} {'min':>6s}")
        for arm, r in rows.items():
            print(f"{arm:28s} {r['n']:3d} {r['mean']:6.1f} {r['min']:6.1f}")
        return 0
    b = Bench(args.set, args.work.resolve())
    b.work.mkdir(parents=True, exist_ok=True)
    b.setup()
    phase = lambda p: args.phase in (p, "all")  # noqa: E731
    train = [t["id"] for t in b.spec["tasks"] if t["phase"] == "train"]
    held = [t["id"] for t in b.spec["tasks"] if t["phase"] == "held"]
    picked = [t for t in args.tasks.split(",") if t]
    w = b.parallel = args.parallel
    nb = not args.no_breakers
    if phase("train"):
        fan([job for tid in train for job in (lambda t=tid: b.single(t, "single-haiku", PROPOSER, False, "train"),
                                              lambda t=tid: b.team(t, "high", "train", nb))], w)
    if phase("learn"):
        b.learn()
    if phase("held"):
        fan([job for tid in held for job in (lambda t=tid: b.single(t, "single-haiku-off", PROPOSER, False, "held"),
                                             lambda t=tid: b.single(t, "single-haiku-on", PROPOSER, True, "held"),
                                             lambda t=tid: b.team(t, "high", "held", nb))]
            + [lambda: b.team(held[0], "extreme", "held", nb)], w)
    if phase("eval"):
        b.evaluate(held)
    if args.phase == "team":
        fan([lambda t=tid: b.team(t, "high", "pick", nb) for tid in picked], w)
    if args.phase == "single":
        fan([lambda t=tid: b.single(t, "single-haiku", PROPOSER, False, "pick") for tid in picked], w)
    out = b.summary()
    print(json.dumps({k: out[k] for k in ("packets", "packets_verified", "calls_per_role", "roles_not_seen", "report")},
                     indent=1))
    print(json.dumps(out["trace"], indent=1))
    log(f"phase done: {args.phase}; summary in {b.work / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
