# ADR 0016: Local teams and learning loop

- Status: Proposed
- Date: 2026-12-05
- Related: [ADR 0015](0015-local-real-use-mode.md), [ADR 0004](0004-model-routes-and-evaluation.md), [ADR 0013](0013-test-design-and-evidence.md), [learning architecture](../architecture/learning.md), [evidence architecture](../architecture/evidence.md)

## Context

ADR 0015 runs one proposer per task. The architecture also describes several independent candidates, diagnostic cross-testing, a selector, an independent reviewer, Extreme-mode challenge waves, and a Harness²-style loop that turns recorded runs into reviewed skills. The owner asked to exercise these on real repositories with real model calls, and to treat the earlier fixture-only limits as superseded where they conflict.

## Decision

Add `forgeproof team` and `forgeproof lab` on top of local mode. Both reuse the library modules instead of reimplementing them.

**Team (`forgeproof/local/team.py`, `roles.py`).**
- Each candidate is a separate proposer run with its own intent, strategy hint (`minimal`, `defensive`, `restructure`) and model. Every candidate goes through the full ADR 0015 pipeline, so only candidates the owner's checks verify are eligible. Candidates run in parallel.
- A diagnostic author sees only the base tree and the task, never a candidate patch. Its scripts (T3, rank-only) run through `run_diagnostic_matrix` against the base and every eligible candidate. Failures rank candidates down; they never reject one.
- When there are at least two eligible candidates, a breaker agent (`--breaker-model`, default Sonnet) gets each candidate applied in its own copy and writes tests that try to show the candidate violates the specification. Breaker tests run against the base and every candidate, like the diagnostics.
- The diagnostic author and the breakers are asked for one assertion per test file, with the specification sentence it relies on quoted in a comment, so one wrong assertion cannot discard several correct ones.
- Model-written tests are untrusted. Without a critic verdict, a diagnostic or breaker test counts only when at least one eligible candidate passes it. A test that every candidate fails is listed as `suspect` and ranks nobody, because either the test is wrong or the fault is shared. The live runs had two such diagnostic tests, and both were wrong.
- A test critic (`--critic-model`, default Sonnet) judges every test that at least one candidate fails. It sees the task text, a copy of the base tree (the specification) and the test file. It never sees a candidate patch or which candidates pass. It answers `VALID` or `INVALID` with a reason. An `INVALID` test is not counted and never drives a repair. A `VALID` test that every candidate fails counts as a shared fault: it counts against every candidate and drives repair, instead of being set aside. If the critic's reply has no readable verdict, or the call fails, the test is treated as if there were no critic. We chose this so an unreadable reply can neither throw away a test nor promote a suspect one. The verdicts are saved in the team summary and in `teams/<team>/critic.json`.
- The tests that count after these rules are the team's validated tests.
- Every generated test and the pass/fail grid are kept in `<git-dir>/forgeproof/teams/<team>/` so the ranking evidence can be audited. When a repair runs, the grid after repair is kept beside it (`matrix-after-repair.json`).
- Repair round (on by default, `--no-repair` to skip, `--max-repairs` caps it at 3 runs per team). Each eligible candidate that fails validated tests gets one repair run. The repair is a new task with its own intent (`<intent>/<label>/repair`), its own signed contract and the same checks, so it goes through the full ADR 0015 pipeline. The proposer is the same model and strategy, and its request also carries the earlier patch and the failing tests' text and output, marked as untrusted data. The contract text does not change. The repaired patch is run against the same validated tests. It replaces the original only when it is eligible and fails strictly fewer of them. Otherwise the original stays. Each attempt (before and after counts, status, whether it replaced the original) is in the team summary under `repairs`, and both attempts are recorded as trajectories.
- `SearchAncestryStore` records eligible candidates and `evaluate_quality_mode` ranks them on validated test failures only (diagnostic and breaker together). Patch size and wall-clock time are recorded but not ranked: time is host noise, and in an earlier run the size tie-break picked a patch that failed a hidden test over two that passed. High mode needs at least two verified, design-independent candidates, else `HOLD_INSUFFICIENT_ALTERNATIVES`. A tie ends in `REASONED_TIE` and selects nothing unless a selector agent names one of the tied candidates. An unparseable selector or reviewer reply never selects or approves.
- The reviewer is advisory, runs with no candidate patch authority, and is refused (`SELF_APPROVAL`) when its model equals any candidate's model. It is told how many validated tests the winner failed, which tests were suspect or marked `INVALID`, and the text and output of up to four failing validated tests (truncated, marked untrusted). A `CONCERNS` verdict does not change the winner, but the status becomes `SELECTED_REVIEW_CONCERNS` so a human reads the notes first.
- Extreme mode runs challenge waves against the incumbent on named axes and passes them to `evaluate_extreme_mode`. Repeated, non-novel or failed waves earn no credit. The "powered" flag is an execution-completeness proxy (checks and diagnostics all ran), not statistical power, and the result says so.
- Challenge-wave patches are scored by the same validated tests as the original candidates. A wave replaces the incumbent only when it is eligible, novel and fails strictly fewer validated tests; patch size no longer counts as an improvement. A wave is "powered" only when every diagnostic cell ran. If a wave replaces the incumbent, the reviewer looks at the new incumbent. A final `SELECTED_QUALITY_SHORTFALL` status means a winner exists but Extreme criteria were not met.
- `--check` replaces the configured checks for one task. The override is signed into the contract (`checks_source: override`), printed in `SUMMARY.md`, and a resume with different checks is refused.
- The team summary is journaled (`TEAM_DECISION`). Applying the winner still goes through `forgeproof apply` and a human.

**Lab (`forgeproof/local/lab.py`).**
- Each run appends an allowlisted record (no check output, keys or signatures) to `lab/trajectories.jsonl`.
- An editor agent reads those records and proposes one declarative skill. It is validated by `forgeproof.lab.skills` (no executable content, ReDoS-safe trigger, size cap, composition checks) and stays pending.
- Approval is an owner-signed record. The approver may not be a proposer seen in the trajectories, nor the editor model that proposed the skill. A trigger must pass a shape check (at most 6 multi-match repeats, no conditionals or back references) and finish a stress match on long adversarial inputs in a child process with a time limit, because CPython `re` has no match timeout. Skill matching at run time uses the same child process, and a timeout means the skill does not activate. A rejected proposal is shown its rejection reason and may correct once. Approved skills are re-verified on every use; tampered or revoked skills are ignored.
- Approved skills are injected into proposer prompts when their trigger matches the task.
- Repair attempts are recorded with an `outcome` field (`replaced_original` or `kept_original`), and the editor is told how many repairs replaced the original.
- `forgeproof lab eval` runs each task with the library off and on and calls `evaluate_paired_arms` with its default thresholds. A promotion needs a measured gain across enough task families.

## Alternatives

Repairing toward every failing test would be simpler, but a wrong test would then pull a correct candidate toward a bug; the critic and the strictly-fewer rule limit that. Keeping patch size as a last tie-break was considered and dropped: a tie now goes to the selector or ends in `REASONED_TIE`.

Running candidates sequentially would be simpler but loses the independence evidence that parallel, separately prompted runs give. Ranking on latency would use more of the metrics but made ties depend on host load. Letting the reviewer break ties would turn an advisory role into a decision-maker.

## Consequences

- Candidates differ by model and strategy hint, but all route through one provider (Claude Agent). That is weaker independence than separate vendors. The `SearchAncestryStore` independence test sees different patches and strategy families; it does not prove different reasoning.
- A breaker sees one candidate's code, so it can be steered by text in that code. Its tests only rank, and a test counts only if another candidate passes it, so one breaker cannot reject a candidate by itself. A breaker test can still assert a detail the specification leaves open that one candidate happens to differ on; the saved tests let a human check that.
- Ranking on fewer validated failures is a proxy. A candidate whose bug no test exposes can still win, and without a selector more teams end in `REASONED_TIE`.
- The test critic is a model and can be wrong both ways: it can mark a correct test `INVALID` (losing evidence) or a wrong test `VALID` (repairing toward a bug). The strictly-fewer rule means a repair toward a wrong test only wins if it fails fewer validated tests overall. By default the critic and the breakers use the same model.
- A repair roughly doubles proposer calls for candidates that fail validated tests. The repair proposer sees test text, so a test written to steer it can influence the patch; the patch still has to pass the owner's checks.
- All roles route through one provider (Claude Agent through OpenCode), and roles and candidates run as subprocesses on the same host. That is weaker independence than separate vendors or machines.
- The diagnostic author and the candidates can share a model. Candidate-blindness is enforced by what the author is shown, not by model choice.
- `skill_misused` is always false: local mode has no misuse detector. The incumbent arm equals the library-off arm because local mode has no frozen incumbent.
- Everything inherits ADR 0015's limits: subprocess isolation, procedural role separation.

- `forgeproof trace` summarizes every model call (role, model, duration, failures, peak concurrency) from `<git-dir>/forgeproof/trace.jsonl`. It records no prompt or output text.

## Validation

`tests/test_local_team.py` (fake roles on a real git repository: cross-testing picks the candidate that survives diagnostics, a validated breaker test ranks the broken candidate down, a test every candidate fails is suspect and not counted, a repair replaces a candidate only when it fails strictly fewer validated tests, a failed or no-better repair keeps the original, an `INVALID` test is ignored and drives no repair, a `VALID` test every candidate fails drives repair, an unreadable critic reply keeps the default rule, equal evidence with different patch sizes is a tie for the selector, the reviewer sees failing test text and output, reviewer concerns show in the status, one-candidate and identical-patch holds, ties without a selector, bad selector labels, reviewer model overlap, unreadable review, repeated Extreme wave) and `tests/test_local_lab.py` (allowlist, skill validation, approval, tamper, revoke, paired evaluation, missing runs). Live runs with Claude Agent through OpenCode are recorded in the [local setup guide](../local-setup.md). `scripts/bench_local.py` runs the task sets in `benchmarks/` and scores the delivered code with hidden tests and a 0-100 quality score from hidden audit suites that no role can see (see [benchmarks/README.md](../../benchmarks/README.md)). The audit suites are written by us and can be wrong too; each reference must score 100 in `--self-check`. No live run of the repair round, the critic or the expert set is recorded yet.
