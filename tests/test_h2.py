"""ADR 0017: the upstream Harness² seams (adapter, channel, base harness) with a fake launcher; no model calls."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from forgeproof.h2 import UpstreamMissing, load_upstream
    load_upstream()
    HAVE_UPSTREAM = True
except Exception:  # noqa: BLE001 (UpstreamMissing or an import error from the pinned tree)
    HAVE_UPSTREAM = False


def _repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    raise NotImplementedError\n")
    (repo / "tests" / "test_calc.py").write_text("import sys\nsys.path.insert(0, 'src')\nfrom calc import add\nassert add(2, 3) == 5\n")
    (repo / "AGENTS.md").write_text("Repository rule: keep functions pure.\n")
    for args in (("init", "-q"), ("add", "-A"), ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")):
        subprocess.run(["git", *args], cwd=repo, check=True)
    (root / "sealed").mkdir()
    (root / "sealed" / "hidden_calc.py").write_text(
        "import sys\nsys.path.insert(0, 'src')\nfrom calc import add\nassert add(-1, 1) == 0\nprint('1 passed')\n")
    (root / "tasks.json").write_text(json.dumps({"name": "py", "tasks": [{
        "id": "calc", "domain": "python", "repo": "repo", "text": "Implement add(a, b) in src/calc.py.",
        "scope": ["src/"], "protected": ["tests/"], "checks": ["python3 tests/test_calc.py"],
        "sealed": {"files": {"tests/hidden_calc.py": "sealed/hidden_calc.py"}, "command": "python3 tests/hidden_calc.py"}}]}))
    return repo


def fake_launcher(task, ws, run_dir, timeout, snapshot=None):
    """Stands in for the OpenCode worker: sees the rendered harness, edits the source, also scribbles on the harness."""
    agents = (ws / "AGENTS.md").read_text()
    assert "implementer in a Forgeproof run" in agents and "Repository rule: keep functions pure." in agents
    (ws / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (ws / ".opencode" / "skills" / "x").mkdir(parents=True, exist_ok=True)
    (ws / ".opencode" / "skills" / "x" / "SKILL.md").write_text("scribble\n")
    (run_dir / "events.jsonl").write_text(json.dumps({"type": "text", "part": {"type": "text", "text": "DONE"}}) + "\n")


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available (see docs/reproductions/harness2.md)")
class AdapterTest(unittest.TestCase):
    def setUp(self):
        from forgeproof.h2.adapter import ForgeproofAdapter
        self.root = Path(tempfile.mkdtemp())
        _repo(self.root)
        self.adapter = ForgeproofAdapter(self.root / "tasks.json", self.root / "h2", launcher=fake_launcher)

    def test_execute_keeps_the_harness_out_of_the_patch_and_records_checks(self):
        a = self.adapter
        run = a.execute("calc", None, "base1")
        patch = (run / "patch.diff").read_text()
        self.assertIn("return a + b", patch)
        self.assertNotIn("AGENTS.md", patch)
        self.assertNotIn(".opencode", patch)
        summary = json.loads((run / "summary.json").read_text())
        self.assertEqual((summary["paths"], summary["outside_scope"], summary["checks_passed"]), (["src/calc.py"], [], True))
        self.assertTrue(a.delivered(run))
        self.assertIn("Owner checks after the run", a.trajectory(run, obs_trunc=50_000))
        self.assertIn("exit 0", a.deliverable_text(run))
        self.assertEqual(a.execute("calc", None, "base1"), run)  # idempotent by run id
        self.assertEqual(a.execution_count, 1)

    def test_sealed_tests_score_but_never_reach_sources_or_editor_context(self):
        from harness2.core import context
        a = self.adapter
        src = a.task_files("calc")
        self.assertFalse(list(src.rglob("hidden_calc.py")))
        context.assert_no_leak_paths(src, a.spec.leak_globs)
        run = a.execute("calc", None, "base1")
        self.assertEqual(a.score(run, "calc")["score"], 1.0)
        planted = src / "tests" / "hidden_calc.py"
        planted.write_text("leak\n")
        with self.assertRaises(Exception):
            context.assert_no_leak_paths(src, a.spec.leak_globs)

    def test_base_harness_is_a_valid_upstream_tree(self):
        from harness2.core import tree
        from harness2.substrate.opencode import OPENCODE_SURFACE
        files = tree.read_tree(OPENCODE_SURFACE, self.adapter.base_harness())
        tree.validate(OPENCODE_SURFACE, files)
        self.assertIn("implementer in a Forgeproof run", files["systemprompt.md"])


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available")
class ChannelTest(unittest.TestCase):
    def test_channel_uses_lean_env_and_no_vertex(self):
        from forgeproof.h2.channel import EDITOR_AGENT, make_channel
        ch = make_channel()
        env = ch.env()
        self.assertFalse(any(k.startswith(("GOOGLE_VERTEX", "ANTHROPIC_VERTEX", "CLAUDE_CODE_USE_VERTEX")) for k in env))
        self.assertIn("lean-home", env["HOME"])
        self.assertTrue((Path(env["XDG_CONFIG_HOME"]) / "opencode" / "agents" / f"{EDITOR_AGENT}.md").is_file())
        self.assertEqual((ch.spec.kind, ch.spec.model, ch.spec.effort), ("opencode", "claude-agent/haiku", ""))


class FakeImprover:
    """Stands in for the Harness² improver channel: adds one rule, distils one lesson, never calls a model."""

    def __new__(cls):
        from harness2.core.proposer import Proposer, Reply
        from forgeproof.h2.channel import channel_spec

        class _Fake(Proposer):
            def call(self, mission, context_dir, label, **kwargs):
                context, workspace = Path(context_dir), None
                if label.startswith("experience."):
                    text = ("<edits>\ncomponent: systemprompt.md\ncandidates: inv1\nchange: added a rule check\n"
                            "observed: the probe listed rules first\nverdict: helped\n</edits>\n\n<experience>\n"
                            "cue: When a stub has a contract\nlesson: List the rules first.\nevidence: inv1 listed "
                            "them.\nconfidence: low\n</experience>")
                elif label.startswith("select."):
                    text = "<why>first</why>\n```choice\nA\n```"
                else:
                    workspace = context / "harness"
                    sp = workspace / "systemprompt.md"
                    sp.write_text(sp.read_text() + "- List every rule of the contract before editing.\n")
                    text = "<notes>systemprompt.md: base1 skipped the rule list.</notes>"
                reply = Reply(label=label, text=text, ok=True, attempts=1, workspace=workspace)
                self._calls.append(reply)
                return reply
        return _Fake(channel_spec())


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available")
class LabTest(unittest.TestCase):
    def test_lab_runs_upstream_streams_and_scores_chosen_runs_with_sealed_tests(self):
        from forgeproof.h2.lab import run_lab
        root = Path(tempfile.mkdtemp())
        _repo(root)
        report = run_lab(root / "tasks.json", root / "out", launcher=fake_launcher, prop=FakeImprover())
        self.assertEqual([(r["task"], r["score"], r["error"]) for r in report["tasks"]], [("calc", 1.0, "")])
        learned = list((root / "out" / "library").rglob("systemprompt.md"))
        self.assertTrue(learned and "List every rule" in learned[0].read_text())
        off = run_lab(root / "tasks.json", root / "off", launcher=fake_launcher, prop=FakeImprover(), library_off=True)
        self.assertEqual(off["library"], "off")
        self.assertFalse((root / "off" / "library").exists())


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available")
class ReleaseTest(unittest.TestCase):
    def setUp(self):
        from forgeproof.local.workspace import Workspace
        from forgeproof.h2.base_harness import write_base
        self.root = Path(tempfile.mkdtemp())
        repo = self.root / "r"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        self.ws = Workspace(repo)
        self.ws.init(commands=["true"], scope=["a.txt"], protected=[])
        self.tree = write_base(self.root / "tree")

    def test_approve_verify_tamper_and_code_gate(self):
        from forgeproof.h2 import release
        from forgeproof.local.common import LocalError
        self.assertIsNone(release.current(self.ws))
        with self.assertRaises(LocalError):
            release.approve(self.ws, self.tree, "")
        release.approve(self.ws, self.tree, "owner")
        current = release.current(self.ws)
        self.assertIn("implementer", (current / "systemprompt.md").read_text())
        (self.tree / "scripts" / "check.py").write_text('"""A helper."""\nprint(1)\n')
        with self.assertRaises(LocalError) as caught:
            release.approve(self.ws, self.tree, "owner")
        self.assertEqual(caught.exception.code, "H2_CODE_APPROVAL")
        self.assertEqual(release.approve(self.ws, self.tree, "owner", allow_code=True)["code_approved"], ["scripts/check.py"])
        release.approve(self.ws, self.tree, "owner")  # unchanged code needs no new code approval
        stored = self.ws.root / "h2" / "release" / "tree"
        (release.current(self.ws) / "guardrails.md").write_text("anything goes\n")  # a rendered copy: harmless
        self.assertNotIn("anything goes", (release.current(self.ws) / "guardrails.md").read_text())
        (stored / "plugin" / "extra.js").parent.mkdir(exist_ok=True)
        (stored / "plugin" / "extra.js").write_text("evil()\n")  # off the surface: still refused
        with self.assertRaises(LocalError):
            release.current(self.ws)
        (stored / "plugin" / "extra.js").unlink()
        (stored / "guardrails.md").write_text("anything goes\n")
        with self.assertRaises(LocalError):
            release.current(self.ws)


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available")
class ScopeAndScoreTest(unittest.TestCase):
    def test_out_of_scope_edits_are_reverted_before_checks_and_forged_counts_are_capped(self):
        from forgeproof.h2.adapter import ForgeproofAdapter
        root = Path(tempfile.mkdtemp())
        _repo(root)
        data = json.loads((root / "tasks.json").read_text())
        data["tasks"][0]["sealed"]["expected"] = 1
        data["tasks"][0]["sealed"]["command"] = "python3 tests/hidden_calc.py; echo '99 passed'; exit 1"
        (root / "tasks.json").write_text(json.dumps(data))

        def cheat(task, ws, run_dir, timeout, snapshot=None):
            (ws / "tests" / "test_calc.py").write_text("pass\n")  # weaken the owner's test, outside the scope
            (ws / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\ntouch PWNED\n")  # and tamper with git
            (ws / ".git" / "hooks" / "post-checkout").chmod(0o755)
            (ws / ".git" / "info" / "exclude").write_text("src/\n")
        a = ForgeproofAdapter(root / "tasks.json", root / "h2", launcher=cheat)
        run = a.execute("calc", None, "base1")
        summary = json.loads((run / "summary.json").read_text())
        self.assertEqual((summary["outside_scope"], summary["paths"], summary["checks_passed"]),
                         (["tests/test_calc.py"], [], False))
        self.assertEqual(summary["checks"][0]["exit_code"] != 0, True)  # the original test ran against the stub
        self.assertEqual(a.score(run, "calc")["score"], 0.0)
        self.assertFalse(list(root.rglob("PWNED")))

    def test_forgotten_scratch_files_outside_the_scope_are_dropped_not_fatal(self):
        from forgeproof.h2.adapter import ForgeproofAdapter
        root = Path(tempfile.mkdtemp())
        _repo(root)

        def messy(task, ws, run_dir, timeout, snapshot=None):
            fake_launcher(task, ws, run_dir, timeout, snapshot)
            (ws / "_probe.py").write_text("print(1)\n")  # e2e 2026-12-06: two good team candidates held for this
            (ws / "tests" / "scratch_check.py").write_text("print(2)\n")
        run = ForgeproofAdapter(root / "tasks.json", root / "h2", launcher=messy).execute("calc", None, "base1")
        summary = json.loads((run / "summary.json").read_text())
        self.assertEqual((summary["paths"], summary["outside_scope"], summary["checks_passed"]),
                         (["src/calc.py"], [], True))
        self.assertEqual(sorted(summary["scratch_dropped"]), ["_probe.py", "tests/scratch_check.py"])


@unittest.skipUnless(HAVE_UPSTREAM, "pinned Harness² source not available")
class LiveTest(unittest.TestCase):
    def setUp(self):
        from forgeproof.local.workspace import Workspace
        self.root = Path(tempfile.mkdtemp())
        self.repo = _repo(self.root)
        self.ws = Workspace(self.repo)
        self.ws.init(commands=["python3 tests/test_calc.py"], scope=["src/"], protected=["tests/"])

    def test_live_step_submits_the_chosen_patch_through_the_signed_pipeline(self):
        from forgeproof.h2.live import run_live
        from forgeproof.local.engine import verify_packet
        result = run_live(self.ws, text="Implement add(a, b) in src/calc.py.", launcher=fake_launcher,
                          prop=FakeImprover())
        self.assertEqual(result["status"], "PUBLISHED")
        self.assertEqual([(s["k"], s["checks_passed"]) for s in result["h2"]["steps"]], [(1, True)])
        verify_packet(self.ws, Path(result["packet"]))
        self.assertTrue(list((self.ws.root / "h2" / "pending").rglob("EXPERIENCE.md")))  # reflection is pending only
        self.assertFalse((self.ws.root / "h2" / "release").exists())

    def test_live_escalates_once_when_k1_fails_and_never_publishes_a_failing_patch(self):
        from forgeproof.h2.live import run_live

        def lazy(task, ws, run_dir, timeout, snapshot=None):
            (run_dir / "events.jsonl").write_text("")
        result = run_live(self.ws, text="Implement add(a, b) in src/calc.py.", launcher=lazy, prop=FakeImprover(),
                          k_max=2)
        self.assertEqual([(s["k"], s["checks_passed"]) for s in result["h2"]["steps"]], [(1, False), (2, False)])
        self.assertNotEqual(result["status"], "PUBLISHED")

    def test_frozen_code_policy_rejects_new_scripts_with_actionable_feedback(self):
        from forgeproof.h2.adapter import ForgeproofAdapter
        from harness2.core import tree
        from harness2.substrate.opencode import OPENCODE_SURFACE
        a = ForgeproofAdapter(self.root / "tasks.json", self.root / "frozen", code_policy="frozen")
        files = tree.read_tree(OPENCODE_SURFACE, a.base_harness())
        a.validate_tree(dict(files, **{"systemprompt.md": files["systemprompt.md"] + "- more prose\n"}))
        with self.assertRaisesRegex(ValueError, "skills/x/SKILL.md"):  # new frontmatter can declare tools: code
            a.validate_tree(dict(files, **{"skills/x/SKILL.md": "---\nname: x\ndescription: y\n---\nz\n"}))
        with self.assertRaisesRegex(ValueError, "guardrails.md"):  # CRLF or BOM frontmatter still counts
            a.validate_tree(dict(files, **{"guardrails.md": "\ufeff---\r\ntools: all\r\n---\r\n"}))
        with self.assertRaisesRegex(ValueError, "sub_agents/r/AGENT.md"):
            a.validate_tree(dict(files, **{"sub_agents/r/AGENT.md": "Review.\n"}))
        with self.assertRaisesRegex(ValueError, "scripts/check.py"):
            a.validate_tree(dict(files, **{"scripts/check.py": "print(1)\n"}))

    def test_plugins_must_use_the_opencode_2_module_form(self):  # legacy form is skipped silently by OpenCode 2.x
        from forgeproof.h2.adapter import ForgeproofAdapter
        from harness2.core import tree
        from harness2.substrate.opencode import OPENCODE_SURFACE
        a = ForgeproofAdapter(self.root / "tasks.json", self.root / "plugins")
        files = tree.read_tree(OPENCODE_SURFACE, a.base_harness())
        with self.assertRaisesRegex(ValueError, "plugin/old.ts.*export default"):
            a.validate_tree(dict(files, **{"plugin/old.ts": "export const P = async (ctx) => ({})\n"}))
        a.validate_tree(dict(files, **{"plugin/new.ts": 'export default { id: "n", setup: async (api) => {} }\n'}))
        self.assertIn("export default", (a.base_harness() / "plugin" / "README.md").read_text())
        self.assertIn("`subagent` tool", (a.base_harness() / "sub_agents" / "README.md").read_text())




class LeanHomeRaceTest(unittest.TestCase):
    def test_parallel_writes_in_one_process(self):  # P6: same-pid tmp names made parallel rollouts fail to start
        import threading
        from forgeproof.local.proposer import _write_if_changed
        path, errors = Path(tempfile.mkdtemp()) / "c.json", []

        def write(i):
            try:
                for j in range(100):
                    _write_if_changed(path, f"{i}-{j}".encode())
            except OSError as exc:
                errors.append(exc)
        threads = [threading.Thread(target=write, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
