import os
import sys
import time
"""Local real-use mode on real temporary git repositories with real subprocess checks (ADR 0015)."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgeproof.local import engine
from forgeproof.local.common import LocalError, patch_paths
from forgeproof.local.engine import apply_packet, run_task, verify_packet
from forgeproof.local.proposer import StaticProposer
from forgeproof.local.workspace import Workspace

GOOD = b"""diff --git a/src/calc.py b/src/calc.py
--- a/src/calc.py
+++ b/src/calc.py
@@ -1,2 +1,2 @@
 def add(a, b):
-    return a - b
+    return a + b
"""
TEST_EDIT = b"""diff --git a/tests/test_calc.py b/tests/test_calc.py
--- a/tests/test_calc.py
+++ b/tests/test_calc.py
@@ -6 +6 @@
-        self.assertEqual(add(2, 3), 5)
+        self.assertEqual(add(2, 3), -1)
"""
STILL_WRONG = GOOD.replace(b"a + b", b"a * b")
TEST = ('import sys, unittest\nsys.path.insert(0, "src")\nfrom calc import add\nclass T(unittest.TestCase):\n'
        '    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\nunittest.main()\n')


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


class LocalModeTest(unittest.TestCase):
    def setUp(self):
        import os
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        sh("git", "init", "-q", "-b", "main", cwd=self.repo)
        sh("git", "config", "user.email", "t@t", cwd=self.repo)
        sh("git", "config", "user.name", "t", cwd=self.repo)
        (self.repo / "src").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "src/calc.py").write_text("def add(a, b):\n    return a - b\n")
        (self.repo / "tests/test_calc.py").write_text(TEST)
        sh("git", "add", "-A", cwd=self.repo)
        sh("git", "commit", "-qm", "init", cwd=self.repo)
        self.ws = Workspace(self.repo)
        self.ws.init(commands=["python3 tests/test_calc.py"], scope=["src/"], protected=["tests/"])

    def run_patch(self, patch, intent="i1", text="fix add"):
        return run_task(self.ws, text=text, scope=None, proposer=StaticProposer(patch), intent=intent)

    def test_good_patch_is_published_verified_and_applied(self):
        result = self.run_patch(GOOD)
        self.assertEqual((result["status"], result["effect"]), ("PUBLISHED", "FIXED"))
        packet = Path(result["packet"])
        self.assertEqual(verify_packet(self.ws, packet, rerun=True)["rerun_passed"], True)
        self.assertEqual(apply_packet(self.ws, packet)["files"], ["src/calc.py"])
        self.assertIn("a + b", (self.repo / "src/calc.py").read_text())

    def test_out_of_scope_and_protected_paths_hold(self):
        self.assertEqual(self.run_patch(TEST_EDIT, "i2")["status"], "HOLD_SCOPE")
        other = GOOD.replace(b"src/calc.py", b"README.md")
        self.assertEqual(self.run_patch(other, "i3")["status"], "HOLD_SCOPE")

    def test_failing_patch_holds_on_the_owners_checks(self):
        result = self.run_patch(STILL_WRONG)
        self.assertEqual((result["status"], result["effect"]), ("HOLD_VERIFY", "FAILED"))
        self.assertNotIn("environment", result["reason"])  # a different failure is a real one
        with self.assertRaises(LocalError):
            apply_packet(self.ws, Path(result["packet"]))

    def test_a_check_that_fails_identically_before_and_after_points_at_the_environment(self):  # e2e 2026-12-10: rustup
        self.ws.init(commands=["echo 'no toolchain' && exit 1"], scope=["src/"], protected=["tests/"], force=True)
        result = self.run_patch(GOOD, "env1")
        self.assertEqual(result["status"], "HOLD_VERIFY")
        self.assertIn("environment may be broken", result["reason"])

    def test_work_left_by_a_proposer_that_died_late_is_still_verified(self):  # e2e 2026-12-12: context window overflow
        from forgeproof.local.proposer import OpenCodeProposer
        bin_dir = Path(tempfile.mkdtemp())
        late, early = bin_dir / "late.sh", bin_dir / "early.sh"
        late.write_text("#!/bin/sh\nprintf 'def add(a, b):\\n    return a + b\\n' > src/calc.py\n"
                        "echo 'Message too long: 170535 tokens exceeds the context window' >&2\nexit 1\n")
        early.write_text("#!/bin/sh\necho 'no such model' >&2\nexit 1\n")
        for script in (late, early):
            script.chmod(0o755)
        kept = run_task(self.ws, text="fix add", scope=None, proposer=OpenCodeProposer(binary=str(late), timeout_s=30),
                        intent="late1")
        self.assertEqual((kept["status"], kept["effect"]), ("PUBLISHED", "FIXED"))
        lost = run_task(self.ws, text="fix add", scope=None, proposer=OpenCodeProposer(binary=str(early), timeout_s=30),
                        intent="early1")
        self.assertEqual(lost["status"], "HOLD_PROPOSER")
        self.assertIn("no such model", lost["reason"])

    def test_a_proposer_out_of_output_before_writing_gets_one_nudged_retry(self):  # e2e 2026-12-12: Arete thought 96K
        from forgeproof.local.proposer import OpenCodeProposer
        script = Path(tempfile.mkdtemp()) / "think.sh"
        script.write_text("#!/bin/sh\ncase \"$*\" in *'used up its whole output budget'*)\n"
                          "  printf 'def add(a, b):\\n    return a + b\\n' > src/calc.py; exit 0;;\nesac\n"
                          "echo 'Error: Response still truncated after two output token limit continuations' >&2\nexit 1\n")
        script.chmod(0o755)
        result = run_task(self.ws, text="fix add", scope=None, proposer=OpenCodeProposer(binary=str(script), timeout_s=30),
                          intent="think1")
        self.assertEqual((result["status"], result["effect"]), ("PUBLISHED", "FIXED"))

    def test_unsafe_patches_never_reach_the_tree(self):
        for name, patch in {"traversal": GOOD.replace(b"src/calc.py", b"src/../../x"),
                            "git dir": GOOD.replace(b"src/calc.py", b".git/hooks/x"),
                            "binary": b"diff --git a/src/a b/src/a\nGIT binary patch\nliteral 0\n",
                            "mode": GOOD.replace(b"--- a", b"old mode 100644\nnew mode 100755\n--- a", 1),
                            "empty": b"\n"}.items():
            with self.subTest(name):
                self.assertTrue(self.run_patch(patch, f"u-{name}")["status"].startswith("HOLD_"))
        self.assertIn("a - b", (self.repo / "src/calc.py").read_text())

    def test_a_patch_that_changes_nothing_is_held(self):
        noop = b"diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a - b\n"
        self.assertTrue(self.run_patch(noop, "noop")["status"].startswith("HOLD_"))

    def test_tampered_packets_fail_verification(self):
        packet = Path(self.run_patch(GOOD)["packet"])
        verify_packet(self.ws, packet)
        original = (packet / "patch.diff").read_bytes()
        (packet / "patch.diff").write_bytes(original.replace(b"a + b", b"a + b + 1"))
        with self.assertRaises(LocalError):
            verify_packet(self.ws, packet)
        (packet / "patch.diff").write_bytes(original)
        receipt = json.loads((packet / "receipt.json").read_text())
        receipt["body"]["effect"] = "FAILED"
        (packet / "receipt.json").write_text(json.dumps(receipt))
        with self.assertRaisesRegex(LocalError, "signature"):
            verify_packet(self.ws, packet)

    def test_same_intent_replays_and_a_different_request_conflicts(self):
        first = self.run_patch(GOOD, "same")
        self.assertEqual(self.run_patch(STILL_WRONG, "same")["status"], first["status"])
        with self.assertRaises(LocalError):
            self.run_patch(GOOD, "same", text="something else")

    def test_crash_between_stages_resumes_without_a_second_proposal(self):
        calls = []

        class Counting(StaticProposer):
            def propose(self, **kw):
                calls.append(1)
                return super().propose(**kw)

        with mock.patch.object(engine, "_build", side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):
                run_task(self.ws, text="fix add", scope=None, proposer=Counting(GOOD), intent="crash")
        result = run_task(self.ws, text="fix add", scope=None, proposer=Counting(GOOD), intent="crash")
        self.assertEqual((result["status"], len(calls)), ("PUBLISHED", 1))

    def test_apply_refuses_a_moved_repository_and_a_dirty_tree(self):
        packet = Path(self.run_patch(GOOD)["packet"])
        (self.repo / "src/calc.py").write_text("def add(a, b):\n    return a - b\n# dirty\n")
        with self.assertRaisesRegex(LocalError, "uncommitted"):
            apply_packet(self.ws, packet)
        sh("git", "commit", "-qam", "move", cwd=self.repo)
        with self.assertRaisesRegex(LocalError, "moved"):
            apply_packet(self.ws, packet)

    def test_baseline_that_already_passes_can_be_refused(self):
        config = json.loads(self.ws.config_path.read_text())
        config["require_baseline_failure"] = True
        config["commands"] = [{"id": "always", "run": "true", "timeout_s": 10}]
        self.ws.config_path.write_text(json.dumps(config))
        self.assertEqual(self.run_patch(GOOD)["status"], "HOLD_NO_SIGNAL")

    def test_a_check_that_hangs_is_killed_and_fails(self):
        config = json.loads(self.ws.config_path.read_text())
        config["commands"] = [{"id": "hang", "run": "sleep 30", "timeout_s": 1}]
        self.ws.config_path.write_text(json.dumps(config))
        self.assertEqual(self.run_patch(GOOD)["status"], "HOLD_VERIFY")

    def test_role_keys_must_be_distinct(self):
        trust = json.loads(self.ws.trust_path.read_text())
        trust["keys"]["verifier"] = trust["keys"]["builder"]
        self.ws.trust_path.write_text(json.dumps(trust))
        with self.assertRaises(LocalError):
            self.ws.trust()

    def test_a_patch_whose_hunk_path_differs_from_its_header_is_held(self):
        sneaky = GOOD.replace(b"+++ b/src/calc.py", b"+++ b/tests/test_calc.py")
        self.assertTrue(self.run_patch(sneaky, "sneaky")["status"].startswith("HOLD_"))
        self.assertIn("a - b", (self.repo / "tests/../src/calc.py").read_text())

    def test_a_published_packet_missing_its_receipt_is_rejected(self):
        packet = Path(self.run_patch(GOOD)["packet"])
        (packet / "receipt.json").unlink()
        with self.assertRaisesRegex(LocalError, "missing"):
            verify_packet(self.ws, packet)
        with self.assertRaises(LocalError):
            apply_packet(self.ws, packet)

    def test_state_lives_inside_the_git_dir_not_the_working_tree(self):
        self.assertEqual(self.ws.root, (self.repo / ".git" / "forgeproof").resolve())
        self.assertFalse((self.repo / ".forgeproof").exists())
        tracked = subprocess.run(["git", "ls-files"], cwd=self.repo, capture_output=True, text=True).stdout
        self.assertNotIn("forgeproof", tracked)

    def test_patch_paths_reads_renames_and_dev_null(self):
        patch = b"diff --git a/src/a b/src/b\nrename from src/a\nrename to src/b\n"
        self.assertEqual(patch_paths(patch), ["src/a", "src/b"])


class RunModelTest(unittest.TestCase):
    """Model CLI calls: transient provider errors are retried, other failures are not, and the trace is honest."""

    def setUp(self):
        import os
        self.dir = Path(tempfile.mkdtemp())
        self.count = self.dir / "count"
        self.trace = self.dir / "trace.jsonl"
        self.env = {"PATH": os.environ["PATH"]}
        patcher = mock.patch.dict(os.environ, {"FORGEPROOF_TRACE": str(self.trace)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake(self, failures: int, message: str) -> list[str]:
        script = self.dir / "fake.sh"
        script.write_text(f"""#!/bin/sh
n=$(cat {self.count} 2>/dev/null || echo 0); n=$((n+1)); echo $n > {self.count}
if [ $n -le {failures} ]; then echo "{message}" >&2; exit 1; fi
echo answer
""")
        script.chmod(0o755)
        return [str(script)]

    def lines(self):
        return [json.loads(x) for x in self.trace.read_text().splitlines()]

    def test_a_transient_error_is_retried_and_each_attempt_traced(self):
        from forgeproof.local.common import run_model
        resets = []
        done = run_model(self.fake(1, "Error: Transport: ECONNRESET"), cwd=self.dir, env=self.env, timeout_s=10,
                         role="proposer", model="m", before_retry=lambda: resets.append(1), delays=(0,))
        self.assertEqual(done.returncode, 0)
        self.assertEqual(resets, [1])
        self.assertEqual([(x["ok"], x["attempt"]) for x in self.lines()], [(False, 1), (True, 2)])

    def test_other_failures_are_not_retried_and_are_traced_as_failed(self):
        from forgeproof.local.common import run_model
        done = run_model(self.fake(5, "Error: invalid model"), cwd=self.dir, env=self.env, timeout_s=10,
                         role="reviewer", model="m", delays=(0,))
        self.assertEqual(done.returncode, 1)
        self.assertEqual([x["ok"] for x in self.lines()], [False])

    def test_retries_stop_at_the_cap(self):
        from forgeproof.local.common import run_model
        done = run_model(self.fake(9, "ECONNRESET"), cwd=self.dir, env=self.env, timeout_s=10, role="breaker",
                         model="m", retries=2, delays=(0,))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(len(self.lines()), 3)

    def test_children_of_a_model_call_die_with_it_and_do_not_hold_it_open(self):
        from forgeproof.local.common import run_model
        mark = f"fp-orphan-{os.getpid()}"
        started = time.monotonic()
        done = run_model(["/bin/sh", "-c", f"(exec -a {mark} sleep 300 &); echo hi"], cwd=self.dir, env=self.env,
                         timeout_s=30, role="proposer", model="m")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(done.stdout, b"hi\n")
        time.sleep(0.5)
        self.assertEqual(subprocess.run(["pgrep", "-f", mark], capture_output=True).stdout, b"")


class MemoryGuardTest(unittest.TestCase):
    def test_a_runaway_command_is_killed_at_the_limit(self):
        from forgeproof.local import common
        root = Path(tempfile.mkdtemp())
        grow = ("python3 -c \"import time\nb=[]\nfor i in range(40):\n    b.append(bytearray(64<<20)); "
                "time.sleep(0.05)\nprint('survived')\"")
        old, common.MEMORY_LIMIT_MB = common.MEMORY_LIMIT_MB, 512
        try:
            result = common.run_command(grow, root, 60, root)
        finally:
            common.MEMORY_LIMIT_MB = old
        self.assertTrue(result["memory_killed"])
        self.assertNotIn("survived", result["output_tail"])
        self.assertFalse(common.run_command("echo ok", root, 30, root)["memory_killed"])

    def test_endless_output_is_cut_and_not_held_in_memory(self):
        from forgeproof.local import common
        root = Path(tempfile.mkdtemp())
        started = time.monotonic()
        result = common.run_command("yes flood", root, 120, root)
        self.assertTrue(result["output_flooded"])
        self.assertLess(time.monotonic() - started, 60)
        self.assertIn("printed more than", result["output_tail"])


    def test_owner_checks_find_toolchains_of_any_language_but_no_secrets(self):  # e2e 2026-12-10: cargo checks failed
        from unittest import mock
        from forgeproof.local import common
        real, root, home = (Path(tempfile.mkdtemp()) for _ in range(3))
        for store in (".rustup/toolchains", ".nvm/versions", ".pyenv/versions", ".asdf/installs", ".docker/bin",
                      ".ssh/bin", ".cache/pip"):
            (real / store).mkdir(parents=True)
        with mock.patch.dict(os.environ, {"HOME": str(real)}):
            out = common.run_command("ls -a $HOME", root, 30, home)["output_tail"].split()
        self.assertEqual(sorted(n for n in out if n not in (".", "..")), [".asdf", ".nvm", ".pyenv", ".rustup"])
        (real / ".rustup" / "settings.toml").write_text("default_toolchain = 'x'\n")
        (real / ".cargo" / "bin").mkdir(parents=True)
        (real / ".cargo" / "credentials.toml").write_text("token = 'secret'\n")
        (real / ".local" / "bin").mkdir(parents=True)
        (real / ".local" / "share" / "app").mkdir(parents=True)
        home2 = Path(tempfile.mkdtemp())
        with mock.patch.dict(os.environ, {"HOME": str(real)}):
            common.link_toolchains(home2)
        self.assertTrue((home2 / ".rustup" / "settings.toml").is_file())
        self.assertTrue((home2 / ".rustup" / "toolchains").is_dir())
        self.assertTrue((home2 / ".cargo" / "bin").is_dir())
        self.assertFalse((home2 / ".cargo" / "credentials.toml").exists())  # credentials never reach the scratch home
        self.assertFalse((home2 / ".local" / "share").exists())  # app data is not a toolchain
        self.assertFalse((home2 / ".rustup").is_symlink())

    def test_sigterm_stops_the_run_and_kills_the_model_cli(self):  # e2e 2026-12-10: the model CLI outlived a killed run
        import signal
        root = Path(tempfile.mkdtemp())
        pidfile = root / "child.pid"
        script = ("import os\nfrom forgeproof.local.cli import stop_on_signals\nfrom forgeproof.local.common import run_model\n"
                  "stop_on_signals()\n"
                  f"run_model(['sh', '-c', 'echo $$ > {pidfile}; exec sleep 60'], cwd='.', env=dict(os.environ), "
                  "timeout_s=120, role='r', model=None)\n")
        parent = subprocess.Popen([sys.executable, "-c", script], cwd=Path(__file__).resolve().parent.parent)
        for _ in range(100):
            if pidfile.exists() and pidfile.read_text().strip():
                break
            time.sleep(0.1)
        child = int(pidfile.read_text())
        parent.send_signal(signal.SIGTERM)
        self.assertEqual(parent.wait(timeout=20), 128 + signal.SIGTERM)
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)

class LeanHomeTest(unittest.TestCase):
    def test_model_calls_get_the_login_but_not_personal_plugins_or_mcp(self):
        from unittest import mock
        from forgeproof.local.proposer import scrubbed_env
        real = Path(tempfile.mkdtemp())
        (real / ".claude").mkdir()
        (real / ".claude" / ".credentials.json").write_text("{}")
        (real / ".claude.json").write_text(json.dumps({"oauthAccount": {"id": 1}, "mcpServers": {"x": {}}, "projects": {}}))
        with mock.patch.dict(os.environ, {"HOME": str(real), "XDG_CACHE_HOME": str(real / ".cache"),
                                          "ANTHROPIC_API_KEY": "secret"}, clear=False):
            os.environ.pop("FORGEPROOF_INHERIT_CONFIG", None)
            env = scrubbed_env()
            home = Path(env["HOME"])
            self.assertNotEqual(home, real)
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            copied = json.loads((home / ".claude.json").read_text())
            self.assertEqual((copied["mcpServers"], "projects" in copied, copied["oauthAccount"]), ({}, False, {"id": 1}))
            self.assertFalse((home / ".claude" / "settings.json").exists())
            self.assertEqual(((home / ".claude.json").stat().st_mode & 0o777, home.stat().st_mode & 0o777), (0o600, 0o700))
            self.assertTrue((home / ".claude" / ".credentials.json").is_symlink())
            self.assertTrue((Path(env["XDG_CONFIG_HOME"]) / "opencode" / "agents" / "forgeproof-worker.md").is_file())
            os.environ["FORGEPROOF_INHERIT_CONFIG"] = "1"
            self.assertEqual(scrubbed_env()["HOME"], str(real))
            os.environ.pop("FORGEPROOF_INHERIT_CONFIG")



class CheckProgramsTest(unittest.TestCase):
    """The worker may run the programs of the owner's checks, whatever the language (no per-language lists)."""

    def test_programs_come_from_the_owners_commands(self):
        from forgeproof.local.proposer import check_programs
        self.assertEqual(check_programs(["cargo test --offline -q", "env CI=1 FOO=x npm test && npx tsc --noEmit",
                                         "PYTHONPATH=. pytest -q | tee log", "/usr/local/bin/go test ./..."]),
                         ["cargo", "go", "npm", "npx", "pytest", "tee"])

    def test_shells_and_wrappers_are_never_allowed(self):
        from forgeproof.local.proposer import check_programs
        self.assertEqual(check_programs(["sh -c 'make'", "bash run.sh", "timeout 60 make test", "eval x", ""]), [])

    def test_the_rendered_agent_keeps_the_denials_and_adds_only_those_programs(self):
        from unittest import mock
        from forgeproof.local.proposer import WORKER_AGENT, worker_agent_for
        real = Path(tempfile.mkdtemp())
        with mock.patch.dict(os.environ, {"HOME": str(real), "XDG_CACHE_HOME": str(real / ".cache")}, clear=False):
            os.environ.pop("FORGEPROOF_INHERIT_CONFIG", None)
            self.assertEqual(worker_agent_for(["python3 tests/run.py"]), WORKER_AGENT)
            self.assertEqual(worker_agent_for(["sh -c x"]), WORKER_AGENT)
            name = worker_agent_for(["cargo test -q"])
            text = (real / ".cache/forgeproof/lean-home/.config/opencode/agents" / f"{name}.md").read_text()
            self.assertIn('    "*": deny\n    "cargo *": allow\n', text)
            for line in ("webfetch: deny", "external_directory: deny", '"python3 *": allow', "checks use (cargo)"):
                self.assertIn(line, text)
            self.assertNotEqual(name, worker_agent_for(["npm test"]))

class WorkerAgentTest(unittest.TestCase):
    def test_the_worker_agent_allows_python_and_denies_other_shell_and_network(self):
        from forgeproof.local.proposer import install_worker_agent
        target = install_worker_agent(Path(tempfile.mkdtemp()))
        text = target.read_text()
        for line in ('"*": deny', '"python3 *": allow', "webfetch: deny", "external_directory: deny"):
            self.assertIn(line, text)
        self.assertEqual(install_worker_agent(target.parent.parent), target)  # idempotent


if __name__ == "__main__":
    unittest.main()
