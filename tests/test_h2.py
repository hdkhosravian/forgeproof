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


def fake_launcher(task, ws, run_dir, timeout):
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


if __name__ == "__main__":
    unittest.main()
