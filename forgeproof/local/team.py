"""Teams: several independent proposers, diagnostic cross-testing, selection, review and challenge waves.

Follows the architecture: candidates are verified one by one, High mode needs pairwise design-independent verified
candidates, the diagnostic author's tests are T3 (rank only, never reject), the selector may only name an eligible
tied candidate, the reviewer must not be a candidate author, and Extreme mode counts novel, powered challenge waves.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.authority.journal import JournalConflictError
from forgeproof.search.ancestry import CandidateNode, SearchAncestryStore
from forgeproof.search.extreme import ChallengeWave, evaluate_extreme_mode
from forgeproof.search.matrix import run_diagnostic_matrix
from forgeproof.search.modes import evaluate_quality_mode

from .common import LocalError, apply_patch, export, run_command, sha256
from .engine import PUBLISHED, run_task, task_id
from .roles import OpenCodeRole, author_breaker, author_diagnostics, review_prompt, select_prompt, verdict_of

STRATEGIES = {
    "minimal": "Make the smallest change that fixes the root cause.",
    "defensive": "Fix the root cause and make the affected code robust against edge cases and bad input, in few lines.",
    "restructure": "Prefer a clearer or simpler formulation of the affected logic, even if it touches a few more lines, "
                   "as long as behavior stays correct.",
}
# Wall-clock latency is recorded but not ranked: it is host noise, and ranking on it would break ties arbitrarily.
# evidence_fail = informative diagnostic failures + validated breaker failures (T3 evidence: it ranks, never rejects).
RANK = (("evidence_fail", False), ("complexity", False))


@dataclass
class Candidate:
    label: str
    family: str
    proposer: object  # has .kind and .propose(...)
    model: str | None = None


class Strategy:
    """Wraps a proposer: adds the assigned approach (and approved learned skills) to the request text."""

    def __init__(self, inner, family: str, extra: str = ""):
        self.inner, self.family, self.extra, self.kind = inner, family, extra, inner.kind

    def propose(self, *, workdir, task, text, scope, protected):
        hint = f"\n\nApproach to use: {STRATEGIES.get(self.family, self.family)}"
        return self.inner.propose(workdir=workdir, task=task, text=text + hint + self.extra, scope=scope,
                                  protected=protected)


def _metrics(packet: Path) -> dict:
    receipt = json.loads((packet / "receipt.json").read_text())["body"] if (packet / "receipt.json").exists() else None
    patch = (packet / "patch.diff").read_text() if (packet / "patch.diff").exists() else ""
    lines = sum(1 for ln in patch.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---")))
    ms = sum(r["duration_ms"] for r in receipt["after"]["results"]) if receipt else 0
    return {"complexity": float(lines), "latency_ms": float(ms), "patch_lines": lines, "duration_ms": ms}


def _touches(packet: Path | None) -> list[str]:
    path = packet / "build.json" if packet else None
    return list(json.loads(path.read_text())["body"].get("touches", [])) if path and path.exists() else []


def _checks(packet: Path | None) -> list[dict]:
    path = packet / "receipt.json" if packet else None
    if not path or not path.exists():
        return []
    return [{"id": c["id"], "exit_code": c["exit_code"]} for c in json.loads(path.read_text())["body"]["after"]["results"]]


def _cell_runner(ws, base: str, patches: dict[str, bytes], files: dict[str, bytes], command: str):
    def run(subject: str, test: str) -> tuple[str, str]:
        with tempfile.TemporaryDirectory(prefix="forgeproof-diag-") as raw:
            tree, home = Path(raw) / "tree", Path(raw) / "home"
            tree.mkdir()
            home.mkdir()
            export(ws.repo, base, tree)
            if subject != "BASE":
                apply_patch(patches[subject], tree)
            stale = tree / "fp_diag"
            if stale.is_symlink() or stale.is_file():
                stale.unlink()
            elif stale.exists():
                shutil.rmtree(stale)
            stale.mkdir()
            for name, data in files.items():
                (tree / "fp_diag" / name).write_bytes(data)
            result = run_command(command.format(test=f"fp_diag/{test}"), tree, 60, home)
        return ("PASS" if result["exit_code"] == 0 else "FAIL"), f"exit {result['exit_code']}"
    return run


def _grid(ws, base: str, live: list[str], rows: dict, files: dict[str, bytes], command: str) -> dict[str, dict]:
    """Run every test file against BASE and every live candidate. Returns {test: {subject: PASS|FAIL|UNKNOWN}}."""
    matrix = run_diagnostic_matrix(
        candidates=tuple(live), test_ids=tuple(sorted(files)), approved_test_ids=frozenset(files),
        budget_cap=(len(live) + 1) * len(files),
        run_cell_fn=_cell_runner(ws, base, {k: rows[k]["patch"] for k in live}, files, command))
    return {t: {s: matrix.cell(s, t).status for s in ("BASE", *live)} for t in sorted(files)}


def _breakers(ws, base: str, live: list[str], rows: dict, breaker: OpenCodeRole, text: str) -> dict[str, bytes]:
    """One breaker run per live candidate, in parallel. Files are prefixed with the target's label."""
    def attack(lab: str) -> dict[str, bytes]:
        with tempfile.TemporaryDirectory(prefix="forgeproof-breaker-") as raw:
            work = Path(raw) / "copy"
            work.mkdir()
            export(ws.repo, base, work)
            apply_patch(rows[lab]["patch"], work)
            try:
                found = author_breaker(breaker, work, text)
            except LocalError:
                return {}
        return {f"{lab}.{name}"[:60]: data for name, data in found.items()}
    out: dict[str, bytes] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(live))) as pool:
        for files in pool.map(attack, live):
            out.update(files)
    return out


def _persist_tests(ws, team: str, files: dict[str, bytes], grid: dict) -> None:
    """Keep the generated tests and their results with the team record so the ranking evidence can be audited."""
    folder = ws.root / "teams" / team / "tests"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    (folder.parent / "matrix.json").write_text(json.dumps(grid, indent=2, sort_keys=True) + "\n")


def run_team(ws, *, text: str, scope: list[str] | None, candidates: list[Candidate], mode: str = "high",
             intent: str | None = None, diagnostics: OpenCodeRole | None = None, reviewer: OpenCodeRole | None = None,
             selector: OpenCodeRole | None = None, challenger: Callable[[str], object] | None = None,
             waves: int = 2, record: Callable[[dict], None] | None = None,
             commands: list[str] | None = None, challenger_model: str | None = None,
             breaker: OpenCodeRole | None = None) -> dict:
    """mode: 'standard' (first verified candidate), 'high' (independent verified alternatives, ranked),
    'extreme' (high plus challenge waves against the incumbent)."""
    import secrets
    if mode not in ("standard", "high", "extreme") or not candidates:
        raise LocalError("bad team mode or no candidates", "TEAM")
    ws.require()
    config = ws.config()
    intent = intent or secrets.token_hex(8)
    team = task_id("team/" + intent)
    store = SearchAncestryStore(ws.root / "search.db")
    authors = frozenset({f"model:{c.model or 'default'}" for c in candidates}
                        | ({f"model:{challenger_model}"} if challenger and challenger_model else set()))
    if reviewer is not None and f"model:{reviewer.model or 'default'}" in authors:
        raise LocalError("the reviewer must not use the same model as a candidate author", "SELF_APPROVAL")

    def one(c: Candidate) -> dict:
        try:
            return run_task(ws, text=text, scope=scope, proposer=c.proposer, intent=f"{intent}/{c.label}",
                            commands=commands)
        except LocalError as error:  # one candidate's failure must not discard the others
            return {"task": task_id(f"{intent}/{c.label}"), "status": f"ERROR_{error.code}", "effect": None,
                    "reason": str(error), "packet": None}

    with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
        results = list(pool.map(one, candidates))
    rows = {}
    for c, r in zip(candidates, results):
        packet = Path(r["packet"]) if r["packet"] else None
        rows[c.label] = {**r, "family": c.family,
                         "metrics": _metrics(packet) if packet else {"complexity": 0.0, "latency_ms": 0.0,
                                                                     "patch_lines": 0, "duration_ms": 0},
                         "packet_path": packet,
                         "patch": (packet / "patch.diff").read_bytes() if packet and (packet / "patch.diff").exists() else b"",
                         "eligible": r["status"] == PUBLISHED}
    first = next((r["packet"] for r in results if r["packet"]), None)
    if first is None:
        code = results[0]["status"].removeprefix("ERROR_")
        raise LocalError(f"every candidate failed before producing a packet: {results[0]['reason']}", code)
    base = json.loads((Path(first) / "contract.json").read_text())["body"]["base"]

    # Cross-testing. The diagnostic author sees only the base; each breaker sees one candidate. Their tests are
    # untrusted: a test counts only when at least one live candidate passes it (otherwise it is "suspect": either
    # the test is wrong or every candidate shares the fault, and it cannot rank anyway). Evidence ranks, never rejects.
    diag = {"tests": [], "breaker_tests": [], "discriminating": {}, "fail_on_all": [], "suspect": []}
    evidence_files: dict[str, bytes] = {}
    diag_command = config.get("diagnostic_command", "python3 {test}")
    live = [lab for lab, row in rows.items() if row["eligible"]]
    files: dict[str, bytes] = {}
    if diagnostics is not None and live:
        with tempfile.TemporaryDirectory(prefix="forgeproof-author-") as raw:
            work = Path(raw) / "copy"
            work.mkdir()
            export(ws.repo, base, work)
            files.update({f"diag.{k}"[:60]: v for k, v in author_diagnostics(diagnostics, work, text).items()})
    if breaker is not None and len(live) >= 2:
        files.update(_breakers(ws, base, live, rows, breaker, text))
    grid: dict[str, dict] = {}
    if files and live:
        grid = _grid(ws, base, live, rows, files, diag_command)
        _persist_tests(ws, team, files, grid)
        diag["tests"] = sorted(t for t in files if t.startswith("diag."))
        diag["breaker_tests"] = sorted(t for t in files if not t.startswith("diag."))
        informative = [t for t in grid if any(grid[t][lab] == "PASS" for lab in live)]
        diag["suspect"] = sorted(set(grid) - set(informative))
        diag["fail_on_all"] = [t for t in grid if all(v == "FAIL" for v in grid[t].values())]
        evidence_files = {t: files[t] for t in informative}
        for lab in live:
            m = rows[lab]["metrics"]
            m["diag_fail"] = float(sum(grid[t][lab] != "PASS" for t in informative if t.startswith("diag.")))
            m["break_fail"] = float(sum(grid[t][lab] != "PASS" for t in informative if not t.startswith("diag.")))
        for i, a_ in enumerate(live):
            for b_ in live[i + 1:]:
                diag["discriminating"][f"{a_}~{b_}"] = [t for t in informative if
                                                        {grid[t][a_], grid[t][b_]} == {"PASS", "FAIL"}]
    for lab in live:
        m = rows[lab]["metrics"]
        m.setdefault("diag_fail", 0.0)
        m.setdefault("break_fail", 0.0)
        m["evidence_fail"] = m["diag_fail"] + m["break_fail"]

    try:
        for lab, row in rows.items():
            if row["eligible"]:
                build = json.loads((row["packet_path"] / "build.json").read_text())["body"]
                store.record_candidate(CandidateNode(row["task"], team, build["patch_sha256"], build["tree_digest"],
                                                     row["family"], (), (), True, True, row["metrics"]))
    except ValueError as error:
        store.close()
        raise LocalError(f"this team intent was used before with different results ({error}); use a new --intent",
                         "CONFLICT") from error
    outcome = {"status": "HOLD_NO_ELIGIBLE", "winner": None, "reason": "no candidate passed the owner's checks"}
    ranked: list[str] = []
    if live:
        by_task = {rows[lab]["task"]: lab for lab in live}
        if mode == "standard":
            outcome = {"status": "SELECTED", "winner": live[0], "reason": "first verified candidate"}
        else:
            decision = evaluate_quality_mode(task=team, mode="high", ancestry=store, rank_priority=RANK)
            ranked = [by_task[t] for t in decision.ranked_candidate_ids if t in by_task]
            outcome = {"status": decision.status, "reason": decision.reason,
                       "winner": by_task.get(decision.selected_candidate_id)}
            key = lambda lab: (rows[lab]["metrics"]["evidence_fail"], rows[lab]["metrics"]["complexity"])  # noqa: E731
            tied = [lab for lab in ranked if key(lab) == key(ranked[0])] if ranked else []
            if decision.status == "REASONED_TIE" and selector is not None and len(tied) > 1:
                reply = selector(select_prompt(text, {lab: rows[lab]["patch"].decode("utf-8", "replace") for lab in tied}))
                picked, _ = verdict_of(reply, tuple(tied))
                if picked in tied:
                    outcome.update(status="SELECTED", winner=picked, reason="selector chose among tied eligible candidates")

    review = None
    winner = outcome["winner"]
    if winner and reviewer is not None:
        m = rows[winner]["metrics"]
        facts = (f"checks: effect {rows[winner]['effect']}; failed diagnostic tests: {m['diag_fail']:g} of "
                 f"{len(diag['tests'])}; failed validated breaker tests: {m['break_fail']:g} of "
                 f"{len(diag['breaker_tests'])}; tests that every candidate fails (suspect, not counted): "
                 f"{', '.join(diag['suspect']) or 'none'}")
        verdict, notes = verdict_of(reviewer(review_prompt(text, rows[winner]["patch"].decode("utf-8", "replace"), facts)),
                                    ("ACCEPT", "CONCERNS"))
        review = {"reviewer": f"model:{reviewer.model or 'default'}", "verdict": verdict, "notes": notes}

    extreme = None
    if mode == "extreme" and winner and challenger is not None:
        extreme = _extreme(ws, team, text, scope, rows, winner, challenger, waves, intent, authors, review,
                           base=base, diag_files=evidence_files, diag_command=diag_command, commands=commands,
                           reviewer=reviewer, task_text=text)
        winner = extreme.pop("winner")
        review = extreme.pop("review", review)
        outcome["winner"] = winner
        if extreme["status"] == "QUALITY_SHORTFALL":
            outcome["status"] = "SELECTED_QUALITY_SHORTFALL"
    if winner and review and review["verdict"] != "ACCEPT" and outcome["status"] == "SELECTED":
        # Advisory only: the winner stays, but the status tells the human to read the reviewer's notes first.
        outcome["status"] = "SELECTED_REVIEW_CONCERNS"

    summary = {"team": team, "mode": mode, "status": outcome["status"], "reason": outcome["reason"],
               "winner": winner, "winner_packet": str(rows[winner]["packet_path"]) if winner else None,
               "candidates": {lab: {"status": r["status"], "effect": r["effect"], "family": r["family"],
                                    "metrics": r["metrics"], "packet": str(r["packet_path"]) if r["packet_path"] else None}
                              for lab, r in rows.items()},
               "ranked": ranked, "diagnostics": diag, "review": review, "extreme": extreme}
    out = ws.root / "teams"
    out.mkdir(mode=0o700, exist_ok=True)
    (out / f"{team}.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    try:
        ws.journal().append("TEAM_DECISION", team, f"team:{team}",
                            {"status": summary["status"], "winner": winner, "mode": mode,
                             "summary_sha256": sha256(json.dumps(summary, sort_keys=True).encode())})
    except JournalConflictError as error:
        store.close()
        raise LocalError("this team intent was decided before with different results; use a new --intent",
                         "CONFLICT") from error
    if record is not None:
        for lab, r in rows.items():
            record({"task": r["task"], "text": text, "candidate": lab, "strategy": r["family"], "family": r["family"],
                    "proposer": next((c.proposer.kind + ":" + lab for c in candidates if c.label == lab), "challenger:" + lab),
                    "mode": mode,
                    "status": r["status"], "effect": r["effect"], "touches": _touches(r["packet_path"]),
                    "patch_lines": r["metrics"]["patch_lines"], "duration_ms": r["metrics"]["duration_ms"],
                    "checks": _checks(r["packet_path"])})
    store.close()
    return summary


def _extreme(ws, team, text, scope, rows, winner, challenger, waves, intent, authors, review, *, base, diag_files,
             diag_command, commands, reviewer, task_text) -> dict:
    """Challenge waves: a fresh proposer tries to beat the incumbent on an axis. Credit follows evaluate_extreme_mode.

    A challenger patch is scored with the same diagnostics as the original candidates. A wave counts as powered only
    when every diagnostic cell ran (PASS or FAIL). If the incumbent changes, the reviewer looks at the new incumbent.
    """
    axes = ("simplicity", "robustness")
    incumbent = winner
    seen = {sha256(rows[lab]["patch"]) for lab in rows if rows[lab]["patch"]}
    records: list[ChallengeWave] = []
    for i in range(waves):
        axis = axes[i % len(axes)]
        wave_id = f"{team}/wave{i + 1}"
        target = rows[incumbent]["task"]
        incumbent_patch = rows[incumbent]["patch"].decode("utf-8", "replace")
        prompt_extra = (f"\n\nChallenge wave on the axis '{axis}'. The current accepted solution is below. Produce a "
                        f"materially better solution on that axis that still satisfies the task, or reproduce the "
                        f"same fix if you cannot do better.\n{incumbent_patch[:6000]}")
        label = f"wave{i + 1}"
        proposer = challenger(prompt_extra)
        try:
            result = run_task(ws, text=text, scope=scope, proposer=proposer, intent=f"{intent}/{label}",
                              commands=commands)
        except LocalError:
            records.append(ChallengeWave(wave_id, axis, target, False, False, 0.0, False, infrastructure_failure=True))
            continue
        packet = Path(result["packet"])
        patch = (packet / "patch.diff").read_bytes() if (packet / "patch.diff").exists() else b""
        digest = sha256(patch) if patch else ""
        novel = bool(patch) and digest not in seen
        seen.add(digest)
        eligible = result["status"] == PUBLISHED
        metrics = _metrics(packet)
        ran_all = bool(diag_files)
        fails, statuses = 0, []
        if eligible and diag_files:
            run = _cell_runner(ws, base, {"X": patch}, diag_files, diag_command)
            statuses = [run("X", t)[0] for t in sorted(diag_files)]
            fails = sum(st != "PASS" for st in statuses)
        metrics["diag_fail"] = float(sum(st != "PASS" for t, st in zip(sorted(diag_files), statuses)
                                         if t.startswith("diag."))) if eligible and diag_files else 0.0
        metrics["break_fail"] = float(fails) - metrics["diag_fail"]
        metrics["evidence_fail"] = float(fails)
        inc = rows[incumbent]["metrics"]
        better = (eligible and novel and
                  (metrics["evidence_fail"], metrics["complexity"]) < (inc.get("evidence_fail", 0.0), inc["complexity"]))
        completeness = 1.0 if eligible and ran_all else (0.5 if eligible else 0.0)
        new_id = None
        if better:
            rows[label] = {**result, "family": "challenge", "metrics": metrics, "packet_path": packet, "patch": patch,
                           "eligible": True}
            new_id = result["task"]
            incumbent = label
        records.append(ChallengeWave(wave_id, axis, target, novel, completeness >= 0.8, completeness, bool(better), new_id))
    if incumbent != winner and reviewer is not None:
        facts = (f"checks: effect {rows[incumbent]['effect']}; failed validated tests: "
                 f"{rows[incumbent]['metrics'].get('evidence_fail', 0):g}; this patch replaced an earlier winner")
        verdict, notes = verdict_of(reviewer(review_prompt(task_text, rows[incumbent]["patch"].decode("utf-8", "replace"),
                                                           facts)), ("ACCEPT", "CONCERNS"))
        review = {"reviewer": f"model:{reviewer.model or 'default'}", "verdict": verdict, "notes": notes}
    approved = bool(review and review["verdict"] == "ACCEPT")
    decision = evaluate_extreme_mode(
        initial_incumbent_id=rows[winner]["task"], applicable_axes=axes, waves=records,
        residual_risk_reviewer_approved=approved,
        residual_risk_reviewer_id=review["reviewer"] if review else None,
        candidate_author_ids=frozenset(authors), expired=True)
    return {"winner": incumbent, "review": review, "status": decision.status, "reason": decision.reason,
            "covered_axes": list(decision.covered_axes), "missing_axes": list(decision.missing_axes),
            "waves": [{"wave": w.wave_id, "axis": w.axis, "novel": w.novel, "powered": w.powered,
                       "improved": w.material_improvement_confirmed} for w in records],
            "note": "powered = checks and every diagnostic cell ran (an execution-completeness proxy, not statistical power)"}
