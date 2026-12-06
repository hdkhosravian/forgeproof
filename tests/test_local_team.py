"""Teams on a real temporary git repository: independent candidates, cross-testing, selection, review, extreme waves."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgeproof.local.common import LocalError
from forgeproof.local.engine import apply_packet
from forgeproof.local.proposer import StaticProposer
from forgeproof.local.roles import OpenCodeRole
from forgeproof.local.team import Candidate, run_team
from forgeproof.local.workspace import Workspace
try:
    from tests.test_local_mode import TEST
except ImportError:  # run from inside tests/
    from test_local_mode import TEST


def patch(expr: str) -> bytes:
    return (b"diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,2 +1,2 @@\n"
            b" def add(a, b):\n-    return a - b\n+    return " + expr.encode() + b"\n")


DIAG = b"import sys\nsys.path.insert(0, 'src')\nfrom calc import add\nsys.exit(0 if add(-1, 1) == 0 else 1)\n"


class FakeRole(OpenCodeRole):
    def __init__(self, role, model, reply="VERDICT: ACCEPT", files=None):
        super().__init__(role, "forgeproof", model)
        self.reply, self.files = reply, files or {}

    def __call__(self, prompt, cwd=None):
        for name, data in self.files.items():
            (Path(cwd) / "fp_diag").mkdir(exist_ok=True)
            (Path(cwd) / "fp_diag" / name).write_bytes(data)
        return self.reply


PICK_A = FakeRole("selector", "m9", reply="VERDICT: a")


class Breaker(FakeRole):
    """Writes a test only into copies whose implementation matches `marker` (it 'found' that candidate's bug)."""

    def __init__(self, model, marker, test):
        super().__init__("breaker", model)
        self.marker, self.test = marker, test

    def __call__(self, prompt, cwd=None):
        if self.marker in (Path(cwd) / "src/calc.py").read_text():
            (Path(cwd) / "fp_diag").mkdir(exist_ok=True)
            (Path(cwd) / "fp_diag" / "break_1.py").write_bytes(self.test)
        return "DONE"


class TeamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        for cmd in (["git", "init", "-q", "-b", "main"], ["git", "config", "user.email", "t@t"], ["git", "config", "user.name", "t"]):
            subprocess.run(cmd, cwd=self.repo, check=True, capture_output=True)
        (self.repo / "src").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "src/calc.py").write_text("def add(a, b):\n    return a - b\n")
        (self.repo / "tests/test_calc.py").write_text(TEST)
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-qm", "i"], cwd=self.repo, check=True, capture_output=True)
        self.ws = Workspace(self.repo)
        self.ws.init(commands=["python3 tests/test_calc.py"], scope=["src/"], protected=["tests/"])

    def cand(self, label, family, expr, model):
        return Candidate(label, family, StaticProposer(patch(expr)), model)

    def team(self, cands, **kw):
        return run_team(self.ws, text="fix add", scope=None, candidates=cands, intent=kw.pop("intent", "t"), **kw)

    def test_cross_testing_ranks_the_candidate_that_survives_the_diagnostics(self):
        cands = [self.cand("a", "minimal", "abs(a) + abs(b)", "m1"), self.cand("b", "defensive", "a + b", "m2"),
                 self.cand("c", "restructure", "a * 0 + 5 if (a, b) == (2, 3) else a - b", "m3")]
        out = self.team(cands, diagnostics=FakeRole("diagnostic_author", "m3", files={"check_1.py": DIAG}),
                        reviewer=FakeRole("reviewer", "m9"))
        self.assertEqual((out["status"], out["winner"]), ("SELECTED", "b"))
        self.assertEqual(out["candidates"]["a"]["metrics"]["diag_fail"], 1.0)
        self.assertEqual(out["candidates"]["b"]["metrics"]["diag_fail"], 0.0)
        self.assertEqual(out["diagnostics"]["discriminating"]["a~b"], ["diag.check_1.py"])
        self.assertEqual(out["review"]["verdict"], "ACCEPT")
        applied = apply_packet(self.ws, Path(out["winner_packet"]))
        self.assertEqual(applied["files"], ["src/calc.py"])

    def test_one_verified_candidate_is_not_enough_for_high_mode(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "a * b", "m2")]
        out = self.team(cands)
        self.assertEqual(out["candidates"]["b"]["status"], "HOLD_VERIFY")
        self.assertEqual(out["status"], "HOLD_INSUFFICIENT_ALTERNATIVES")
        self.assertIsNone(out["winner"])

    def test_identical_patches_from_two_proposers_are_not_independent(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "a + b", "m2")]
        self.assertEqual(self.team(cands)["status"], "HOLD_INSUFFICIENT_ALTERNATIVES")

    def test_a_tie_without_a_selector_selects_nothing(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        out = self.team(cands)
        self.assertEqual((out["status"], out["winner"]), ("REASONED_TIE", None))

    def test_a_selector_naming_an_unknown_label_cannot_pick_a_winner(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        out = self.team(cands, selector=FakeRole("selector", "m9", reply="VERDICT: zzz"))
        self.assertIsNone(out["winner"])

    def test_the_selector_can_only_pick_among_the_tied_top_candidates(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2"),
                 self.cand("c", "restructure", "abs(a) + abs(b)", "m3")]
        out = self.team(cands, diagnostics=FakeRole("diagnostic_author", "m3", files={"d.py": DIAG}),
                        selector=FakeRole("selector", "m9", reply="VERDICT: c"))
        self.assertEqual(out["candidates"]["c"]["metrics"]["diag_fail"], 1.0)
        self.assertIsNone(out["winner"])

    def test_challenger_patches_are_scored_by_the_diagnostics_and_get_no_free_pass(self):
        cands = [self.cand("a", "minimal", "abs(a) + abs(b)", "m1"), self.cand("b", "defensive", "abs(a) + abs(b) + 0", "m2")]
        out = self.team(cands, mode="extreme", waves=1, selector=PICK_A,
                        diagnostics=FakeRole("diagnostic_author", "m3", files={"d.py": DIAG}),
                        reviewer=FakeRole("reviewer", "m9"), challenger_model="m4",
                        challenger=lambda extra: StaticProposer(patch("abs(a) + abs(b) + 0 * a")))
        # Every candidate fails d.py, so it is suspect (wrong test or shared fault) and ranks nobody.
        self.assertEqual(out["diagnostics"]["suspect"], ["diag.d.py"])
        self.assertEqual(out["candidates"]["a"]["metrics"]["diag_fail"], 0.0)
        self.assertFalse(out["extreme"]["waves"][0]["improved"])
        self.assertEqual(out["winner"], "a")

    def test_the_reviewer_cannot_share_the_challenger_model(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        with self.assertRaisesRegex(LocalError, "reviewer"):
            self.team(cands, mode="extreme", reviewer=FakeRole("reviewer", "m4"), challenger_model="m4",
                      challenger=lambda extra: StaticProposer(patch("a + b")))

    def test_check_override_is_recorded_in_the_contract_and_summary(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        out = self.team(cands, commands=["python3 tests/test_calc.py"], intent="ovr", selector=PICK_A)
        packet = Path(out["candidates"]["a"]["packet"])
        contract = json.loads((packet / "contract.json").read_text())["body"]
        self.assertEqual(contract["checks_source"], "override")
        self.assertIn("(override)", (packet / "SUMMARY.md").read_text())
        with self.assertRaises(LocalError) as caught:
            self.team(cands, commands=["true"], intent="ovr", selector=PICK_A)
        self.assertEqual(caught.exception.code, "CONFLICT")

    def test_one_failed_candidate_does_not_discard_the_others(self):
        class Boom:
            kind = "boom"

            def propose(self, **kw):
                raise LocalError("proposer exploded", "PROPOSER")
        cands = [self.cand("a", "minimal", "a + b", "m1"), Candidate("b", "defensive", Boom(), "m2")]
        out = self.team(cands, mode="standard")
        self.assertEqual(out["winner"], "a")
        self.assertTrue(out["candidates"]["b"]["status"].startswith("ERROR_") or out["candidates"]["b"]["status"].startswith("HOLD"))

    def test_a_validated_breaker_test_ranks_the_broken_candidate_down(self):
        cands = [self.cand("a", "minimal", "abs(a) + abs(b)", "m1"), self.cand("b", "defensive", "a + b + 0", "m2")]
        out = self.team(cands, breaker=Breaker("m5", "abs(", DIAG), selector=PICK_A)
        self.assertEqual(out["candidates"]["a"]["metrics"]["break_fail"], 1.0)
        self.assertEqual(out["candidates"]["b"]["metrics"]["break_fail"], 0.0)
        self.assertEqual(out["winner"], "b")
        self.assertTrue((self.ws.root / "teams" / out["team"] / "tests" / "a.break_1.py").exists())
        self.assertTrue((self.ws.root / "teams" / out["team"] / "matrix.json").exists())

    def test_a_test_every_candidate_fails_is_suspect_and_not_counted(self):
        never = b"import sys\nsys.exit(1)\n"
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "a + b + 0", "m2")]
        out = self.team(cands, diagnostics=FakeRole("diagnostic_author", "m3", files={"bad.py": never}), selector=PICK_A)
        self.assertEqual(out["diagnostics"]["suspect"], ["diag.bad.py"])
        self.assertEqual(out["candidates"]["a"]["metrics"]["evidence_fail"], 0.0)

    def test_reviewer_concerns_are_visible_in_the_status(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "a + b + 0 * a", "m2")]
        out = self.team(cands, reviewer=FakeRole("reviewer", "m9", reply="VERDICT: CONCERNS"),
                        selector=PICK_A)
        self.assertEqual(out["status"], "SELECTED_REVIEW_CONCERNS")

    def test_the_reviewer_cannot_share_a_model_with_a_candidate(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        with self.assertRaisesRegex(LocalError, "reviewer"):
            self.team(cands, reviewer=FakeRole("reviewer", "m1"))

    def test_an_unreadable_review_counts_as_concerns_never_approval(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        out = self.team(cands, reviewer=FakeRole("reviewer", "m9", reply="looks great!"), selector=PICK_A)
        self.assertEqual(out["review"]["verdict"], "CONCERNS")

    def test_extreme_mode_gives_no_credit_to_a_wave_that_repeats_the_incumbent(self):
        cands = [self.cand("a", "minimal", "a + b", "m1"), self.cand("b", "defensive", "sum((a, b))", "m2")]
        out = self.team(cands, mode="extreme", waves=2, diagnostics=FakeRole("diagnostic_author", "m2", files={"c.py": DIAG}),
                        reviewer=FakeRole("reviewer", "m9"), selector=PICK_A,
                        challenger=lambda extra: StaticProposer(patch("a + b")))
        self.assertEqual(out["extreme"]["status"], "QUALITY_SHORTFALL")
        self.assertFalse(any(w["novel"] for w in out["extreme"]["waves"][:1]))


if __name__ == "__main__":
    unittest.main()
