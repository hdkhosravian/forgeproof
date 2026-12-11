"""ForgeproofAdapter: the upstream Harness² `BenchmarkAdapter` for coding tasks on git repositories (ADR 0017).

A task set is a JSON file:

    {"name": "rust-storage", "tasks": [{
        "id": "lsm", "domain": "rust-storage", "repo": "/path/to/repo", "ref": "HEAD",
        "text": "Implement ...", "scope": ["src/"], "protected": ["tests/"],
        "checks": ["cargo test --offline -q"], "check_timeout": 600,
        "sealed": {"files": {"tests/hidden.rs": "/path/outside/the/repo/hidden.rs"},
                   "command": "cargo test --offline -q --test hidden", "timeout": 900}}]}

Relative paths resolve against the task-set file. Sealed files never enter a workspace before scoring and match
`leak_globs`, so the upstream tripwires keep them out of every editor context.
"""
from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import load_upstream

load_upstream()

from harness2.benchmarks.jobbench import render_opencode_tree  # noqa: E402
from harness2.core.spec import BenchPrompts, BenchSpec  # noqa: E402
from harness2.substrate.opencode import OpencodeSubstrate, render_events  # noqa: E402

from ..local.common import git, in_scope, run_command, run_model  # noqa: E402
from ..local.proposer import WORKER_AGENT, drop_scratch, scrubbed_env  # noqa: E402
from .base_harness import write_base  # noqa: E402
from .channel import channel_spec  # noqa: E402

PROMPTS = BenchPrompts(
    work=("Software engineering in an existing code repository. The agent receives a written specification "
          "(docstrings, doc comments, task text) and must change source files so the code meets it exactly, under "
          "the owner's checks, without touching tests or files outside the allowed paths."),
    domain_word="codebase area",
    deliverable_word="patch",
    inv_levers=(
        "- turn the specification into an explicit rule list before coding and check each rule against the code\n"
        "- run the repository's tests early and again at the end; write small throwaway checks for rules the "
        "tests do not cover, especially error paths, edge values and concurrency\n"
        "- keep changes inside the allowed paths; never weaken tests\n"
        "- reread the final diff against the rule list before finishing"),
    dom_levers=(
        "- encode the area's invariants and failure modes (for example durability ordering, crash recovery, "
        "locking scope, numeric exactness, error kinds), not one task's names or values\n"
        "- add helper scripts or skills only for checks this area needs repeatedly\n"
        "- state the language and toolchain conventions the owner's checks rely on"),
    yardstick=("Did the run list the specification's rules, implement every one, exercise error paths and edge "
               "cases with its own checks, keep to the allowed paths, and leave the owner's checks passing?"),
    selection_checks=("Prefer the patch that passes the owner's checks, follows every stated rule of the "
                      "specification including error and edge behaviour, stays inside the allowed paths, and is "
                      "simplest to read and maintain."),
)

HARNESS_PATHS = ("AGENTS.md", ".opencode", "scripts")
_CARGO = re.compile(r"test result: \w+\. (\d+) passed; (\d+) failed")


@dataclass
class Task:
    id: str
    domain: str
    repo: Path
    text: str
    ref: str = "HEAD"
    scope: list[str] = field(default_factory=list)
    protected: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    check_timeout: int = 600
    sealed_files: dict[str, Path] = field(default_factory=dict)
    sealed_command: str = ""
    sealed_timeout: int = 900
    sealed_expected: int = 0  # number of sealed tests; caps a forged "N passed" line


def load_task_set(path: Path) -> tuple[str, list[Task]]:
    path = Path(path).resolve()
    data = json.loads(path.read_text())
    base = path.parent
    tasks = []
    for t in data["tasks"]:
        sealed = t.get("sealed") or {}
        tasks.append(Task(
            id=t["id"], domain=t.get("domain", data.get("name", "default")), repo=(base / t["repo"]).resolve(),
            text=t["text"], ref=t.get("ref", "HEAD"), scope=list(t.get("scope", [])),
            protected=list(t.get("protected", [])), checks=list(t.get("checks", [])),
            check_timeout=int(t.get("check_timeout", 600)),
            sealed_files={rel: (base / src).resolve() for rel, src in (sealed.get("files") or {}).items()},
            sealed_command=sealed.get("command", ""), sealed_timeout=int(sealed.get("timeout", 900)),
            sealed_expected=int(sealed.get("expected", 0))))
    ids = [t.id for t in tasks]
    if len(set(ids)) != len(ids) or not all(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", i) for i in ids):
        raise ValueError("task ids must be unique, lower-case and path-safe")
    return data.get("name", path.stem), tasks


def worker_prompt(task: Task) -> str:
    return (f"Task:\n{task.text}\n\n"
            f"Allowed paths (exact files, directory prefixes ending in /, or globs): {', '.join(task.scope) or '(none)'}\n"
            f"Forbidden paths: {', '.join(task.protected) or '(none)'}\n")


class ForgeproofAdapter:
    """Upstream BenchmarkAdapter. Executes the `forgeproof-worker` OpenCode agent with a rendered harness."""

    def __init__(self, task_set: Path, root: Path, *, solver_model: str = "claude-agent/haiku",
                 improver_model: str = "claude-agent/haiku", timeout: int = 1800, launcher=None,
                 code_policy: str = "allow", base_tree: Path | None = None):
        self.name, tasks = load_task_set(task_set)
        self.by_id = {t.id: t for t in tasks}
        self.root = Path(root).resolve()
        self.solver_model = solver_model
        self.timeout = timeout
        self.launcher = launcher or self._opencode_launch
        self.substrate = OpencodeSubstrate()
        channel = channel_spec(improver_model)
        sealed_names = sorted({Path(rel).name for t in tasks for rel in t.sealed_files})
        self.spec = BenchSpec(
            name="fp", runs_root=self.root / "runs", install_mode="workspace_agents_md", prompts=PROMPTS,
            channels={"proposer": channel, "selector": channel}, domain_word="codebase area",
            leak_globs=tuple(f"**/{n}" for n in sealed_names) + ("sealed/**",), allow_subagents=True)
        self.execution_count = 0
        self.code_policy = code_policy  # "frozen": no new or changed code files (live runs on a real repository)
        if not (self.base_harness() / "systemprompt.md").is_file():
            if base_tree:
                shutil.copytree(base_tree, self.base_harness())
            else:
                write_base(self.base_harness())

    # --- tasks -------------------------------------------------------------------------------------------------
    def tasks(self, split: str = "all") -> list[str]:
        return list(self.by_id)

    def domain_of(self, task_id: str) -> str:
        return self.by_id[task_id].domain

    def task_prompt(self, task_id: str) -> str:
        return worker_prompt(self.by_id[task_id])

    def task_files(self, task_id: str) -> Path:
        """The repository snapshot the work starts from (no .git, no sealed files)."""
        target = self.root / "sources" / task_id
        if not target.is_dir():
            _export(self.by_id[task_id], target)
        return target

    def base_harness(self) -> Path:
        return self.root / "base_harness"

    def validate_tree(self, harness: dict[str, str]) -> None:
        """Upstream validates the OpenCode surface. Plugins must use the OpenCode 2.x module form, or OpenCode skips them
        silently. With the frozen policy, code (any non-Markdown file) must match the base harness: new scripts and
        plugins need owner approval before they run on a real repository."""
        from .base_harness import code_changes, plugin_errors
        bad = plugin_errors(harness)
        if bad:
            raise ValueError(f"OpenCode 2.x would not load these plugins: {', '.join(bad)}. A plugin must be "
                             "`export default { id: \"<name>\", setup: async (api) => { api.tool.hook(\"execute.before\", "
                             "(t) => {...}) } }`; see plugin/README.md.")
        if self.code_policy != "frozen":
            return
        from harness2.core import tree
        from harness2.substrate.opencode import OPENCODE_SURFACE
        changed = code_changes(tree.read_tree(OPENCODE_SURFACE, self.base_harness()), harness)
        if changed:
            raise ValueError("This run may not add, change or remove scripts, plugins, subagents or Markdown "
                             f"frontmatter (they need owner approval first): {', '.join(changed)}. Express the change "
                             "in the prose of Markdown components instead.")

    # --- execution ---------------------------------------------------------------------------------------------
    def execute(self, task_id: str, harness_dir: Path | None, run_id: str, *, timeout: int | None = None) -> Path:
        task = self.by_id[task_id]
        run_dir = self.root / "executions" / re.sub(r"[^A-Za-z0-9_.-]+", "_", run_id)
        if (run_dir / "summary.json").is_file():
            return run_dir  # idempotent by run id
        shutil.rmtree(run_dir, ignore_errors=True)
        ws = run_dir / "ws"
        _export(task, ws)
        for step in (("init", "-q"), ("add", "-A"),
                     ("-c", "user.name=forgeproof", "-c", "user.email=forgeproof@local", "commit", "-qm", "base")):
            git(*step, cwd=ws)
        base = git("rev-parse", "HEAD", cwd=ws).decode().strip()
        snapshot = Path(tempfile.mkdtemp(prefix="fp-h2-git-")) / "git"  # outside run_dir: restored before any read
        shutil.copytree(ws / ".git", snapshot)
        rendered = render_harness(harness_dir or self.base_harness(), ws)
        self.execution_count += 1
        started = time.time()
        error = ""
        try:
            self.launcher(task, ws, run_dir, int(timeout or self.timeout), snapshot)
        except Exception as exc:  # a dead rollout is recorded, never raised (upstream contract)
            error = f"{type(exc).__name__}: {exc}"
        shutil.rmtree(ws / ".git", ignore_errors=True)
        shutil.copytree(snapshot, ws / ".git")
        shutil.rmtree(snapshot.parent, ignore_errors=True)
        unrender_harness(ws, rendered)
        scratch = drop_scratch(ws, task.scope, task.protected)
        _git(ws, "add", "-A")
        paths = _changed(ws, base)
        outside = [p for p in paths if not in_scope(p, task.scope) or (task.protected and in_scope(p, task.protected))]
        paths = [p for p in paths if p not in outside]  # out-of-scope edits (for example weakened tests) are dropped
        patch = _git(ws, "diff", "--cached", "--binary", "--no-color", "--no-ext-diff", "--no-textconv", base, "--",
                     *[f":(literal){p}" for p in paths]) if paths else b""
        (run_dir / "patch.diff").write_bytes(patch)
        # Owner checks run on a fresh export with only the in-scope patch, never in the agent's workspace.
        clean = Path(tempfile.mkdtemp(prefix="fp-h2-check-"))
        home = Path(tempfile.mkdtemp(prefix="fp-h2-home-"))
        try:
            _export(task, clean)
            applied = not patch or subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], input=patch, cwd=clean,
                                                  capture_output=True).returncode == 0
            if not applied:
                error = error or "patch did not apply to a fresh export"
            checks = [{"command": c, **run_command(c, clean, task.check_timeout, home)} for c in task.checks]
        finally:
            shutil.rmtree(home, ignore_errors=True)
            shutil.rmtree(clean, ignore_errors=True)
        summary = {"task": task_id, "run_id": run_id, "error": error, "wall_s": round(time.time() - started, 1),
                   "paths": paths, "outside_scope": outside, "scratch_dropped": scratch, "patch_bytes": len(patch),
                   "checks": [{k: c[k] for k in ("command", "exit_code", "timed_out", "duration_ms")} for c in checks],
                   "checks_passed": applied and bool(checks) and not outside and all(c["exit_code"] == 0 for c in checks)}
        (run_dir / "checks.txt").write_text(_checks_text(checks, outside))
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2))
        return run_dir

    def _opencode_launch(self, task: Task, ws: Path, run_dir: Path, timeout: int, snapshot: Path) -> None:
        binary = shutil.which("opencode") or str(Path.home() / ".opencode/bin/opencode")
        env = scrubbed_env()
        env["OPENCODE_PERMISSION"] = json.dumps({"external_directory": {"*": "deny", str(ws): "allow", f"{ws}/**": "allow"}})
        command = [binary, "run", "--standalone", "--archived", "--agent", WORKER_AGENT, "--format", "json",
                   "--model", self.solver_model, worker_prompt(task)]
        done = run_model(command, cwd=ws, env=env, timeout_s=timeout, role="h2-executor", model=self.solver_model,
                         label=task.id, retries=1,
                         before_retry=lambda: _reset(ws, snapshot))
        (run_dir / "events.jsonl").write_bytes(done.stdout)
        (run_dir / "stderr.txt").write_bytes(done.stderr[-20000:])
        if done.returncode != 0:
            raise RuntimeError(f"worker exit {done.returncode}")

    # --- read-back ---------------------------------------------------------------------------------------------
    def delivered(self, run_dir: Path) -> bool:
        s = _summary(run_dir)
        return bool(s.get("patch_bytes"))

    def trajectory(self, run_dir: Path, *, obs_trunc: int) -> str:
        events = run_dir / "events.jsonl"
        body = render_events(events, obs_trunc=obs_trunc, max_chars=400_000) if events.is_file() else "(no events)"
        checks = (run_dir / "checks.txt").read_text() if (run_dir / "checks.txt").is_file() else ""
        return f"{body}\n[OBSERVATION] Owner checks after the run (run by Forgeproof, not by the agent):\n{checks}"

    def deliverable_text(self, run_dir: Path) -> str:
        patch = (run_dir / "patch.diff").read_text(errors="replace") if (run_dir / "patch.diff").is_file() else ""
        checks = (run_dir / "checks.txt").read_text() if (run_dir / "checks.txt").is_file() else ""
        return f"# Patch\n\n```diff\n{patch}\n```\n\n# Owner checks\n\n{checks}"

    def deliverable_files(self, run_dir: Path) -> dict[str, str]:
        out = {}
        for name in ("patch.diff", "checks.txt"):
            if (run_dir / name).is_file():
                out[name] = (run_dir / name).read_text(errors="replace")
        return out

    # --- scoring (sealed; never shown to an editor) ------------------------------------------------------------
    def score(self, run_dir: Path, task_id: str) -> dict | None:
        task = self.by_id[task_id]
        if not task.sealed_command:
            return None
        work = Path(tempfile.mkdtemp(prefix="fp-h2-score-"))
        home = Path(tempfile.mkdtemp(prefix="fp-h2-home-"))
        try:
            _export(task, work)
            patch = run_dir / "patch.diff"
            if patch.is_file() and patch.stat().st_size:
                applied = subprocess.run(["git", "apply", "--whitespace=nowarn", str(patch)], cwd=work,
                                         capture_output=True)
                if applied.returncode != 0:
                    return {"score": 0.0, "passed": 0, "failed": 0, "error": "patch did not apply"}
            for rel, src in task.sealed_files.items():
                (work / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, work / rel)
            result = run_command(task.sealed_command, work, task.sealed_timeout, home)
            # shortcut: counts come from the output of code under test, so a patch can still forge them in-process;
            # the expected count and the exit code bound that. Use a runner-written report if this score gates releases.
            passed, failed = _counts(result["output_tail"])
            if result["exit_code"] != 0:
                failed = max(failed, 1)  # a failing run never scores full
            total = task.sealed_expected or passed + failed
            passed = max(0, min(passed, total - failed))
            score = passed / total if total else 0.0  # no recognisable summary: fail closed
            return {"score": round(score, 4), "passed": passed, "failed": failed, "exit_code": result["exit_code"],
                    "n_passed": passed, "n_criteria": total, "all_pass": bool(total) and passed == total}
        finally:
            shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(home, ignore_errors=True)


def render_harness(harness_dir: Path, ws: Path) -> list[str]:
    """Render with the upstream JobBench OpenCode renderer and copy it into the workspace. The repository's own
    AGENTS.md is kept by appending it. Returns the workspace paths written, so they can be removed again."""
    render = Path(tempfile.mkdtemp(prefix="fp-h2-render-"))
    try:
        render_opencode_tree(Path(harness_dir), render / "out", {})
        out = render / "out"
        written = []
        for item in sorted(out.rglob("*")):
            if item.is_dir():
                continue
            rel = item.relative_to(out).as_posix()
            target = ws / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            body = item.read_bytes()
            if rel == "AGENTS.md" and target.is_file():
                body = body + b"\n\n# Repository instructions (from the repository's AGENTS.md)\n\n" + target.read_bytes()
            target.write_bytes(body)
            written.append(rel)
        return written
    finally:
        shutil.rmtree(render, ignore_errors=True)


def _export(task: Task, target: Path) -> None:
    """`git archive` of the task's ref into `target`: tracked files only, no .git."""
    target.mkdir(parents=True, exist_ok=True)
    data = subprocess.run(["git", "archive", "--format=tar", task.ref], cwd=task.repo, capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(target, filter="data")


def unrender_harness(ws: Path, rendered: list[str]) -> None:
    """Undo the harness render: restore tracked files, delete the rest (including dirs the render created)."""
    tracked = set(_git(ws, "ls-files").decode().splitlines())
    for rel in rendered:
        if rel in tracked:
            _git(ws, "checkout", "-q", "HEAD", "--", f":(literal){rel}")
        else:
            (ws / rel).unlink(missing_ok=True)
    # AGENTS.md and .opencode/ belong to the harness: worker edits there are never part of the patch.
    owned = [p for p in tracked if p == "AGENTS.md" or p.startswith(".opencode/")]
    if owned:
        _git(ws, "checkout", "-q", "HEAD", "--", *[f":(literal){p}" for p in owned])
    _git(ws, "clean", "-qfdx", "--", "AGENTS.md", ".opencode")
    for top in HARNESS_PATHS:  # drop directories the render created and left empty
        d = ws / top
        if d.is_dir() and not any(f.is_file() for f in d.rglob("*")):
            shutil.rmtree(d, ignore_errors=True)


def _git(ws: Path, *args: str) -> bytes:
    """git with repository hooks and fsmonitor off (the workspace was in model hands)."""
    return git("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", *args, cwd=ws)


def _reset(ws: Path, snapshot: Path) -> None:
    """Before a retry: trusted .git from the pre-rollout snapshot, then drop the failed attempt (harness kept)."""
    shutil.rmtree(ws / ".git", ignore_errors=True)
    shutil.copytree(snapshot, ws / ".git")
    _git(ws, "checkout", "-q", "--", ".")
    _git(ws, "clean", "-qfd", "-e", "AGENTS.md", "-e", ".opencode", "-e", "scripts")


def _changed(ws: Path, base: str) -> list[str]:
    out = _git(ws, "diff", "--cached", "--name-only", "-z", "--no-renames", "--no-ext-diff", base)
    return [p for p in out.decode().split("\0") if p]


def _summary(run_dir: Path) -> dict:
    try:
        return json.loads((run_dir / "summary.json").read_text())
    except (OSError, ValueError):
        return {}


def _checks_text(checks: list[dict], outside: list[str]) -> str:
    lines = []
    for c in checks:
        lines.append(f"$ {c['command']}\nexit {c['exit_code']}{' (timed out)' if c['timed_out'] else ''}\n"
                     f"{c['output_tail'].rstrip()}\n")
    if outside:
        lines.append("Changed paths outside the allowed scope (the verifier rejects these): " + ", ".join(outside))
    return "\n".join(lines) or "(no owner checks configured)"


def _counts(output: str) -> tuple[int, int]:
    cargo = _CARGO.findall(output)
    if cargo:
        return sum(int(p) for p, _ in cargo), sum(int(f) for _, f in cargo)
    ran = re.findall(r"^Ran (\d+) tests?", output, re.M)  # unittest
    if ran:
        bad = sum(int(n) for n in re.findall(r"(?:failures|errors|skipped|expected failures|unexpected successes)=(\d+)",
                                             output.rsplit("Ran ", 1)[-1]))  # only plain passes count
        return int(ran[-1]) - bad, bad
    passed = sum(int(m.group(1)) for m in re.finditer(r"(\d+) passed", output))
    failed = sum(int(m.group(1)) for m in re.finditer(r"(\d+) failed", output))
    return passed, failed
