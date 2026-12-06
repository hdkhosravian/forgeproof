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
- Model-written tests are untrusted. A diagnostic or breaker test counts only when at least one eligible candidate passes it. A test that every candidate fails is listed as `suspect` and ranks nobody, because either the test is wrong or the fault is shared. The live runs had two such diagnostic tests, and both were wrong.
- Every generated test and the pass/fail grid are kept in `<git-dir>/forgeproof/teams/<team>/` so the ranking evidence can be audited.
- `SearchAncestryStore` records eligible candidates and `evaluate_quality_mode` ranks them (validated test failures, diagnostic and breaker together, then patch size). Wall-clock time is recorded but not ranked, because it is host noise. High mode needs at least two verified, design-independent candidates, else `HOLD_INSUFFICIENT_ALTERNATIVES`. A tie ends in `REASONED_TIE` and selects nothing unless a selector agent names one of the tied candidates. An unparseable selector or reviewer reply never selects or approves.
- The reviewer is advisory, runs with no candidate patch authority, and is refused (`SELF_APPROVAL`) when its model equals any candidate's model. It is told how many validated tests the winner failed and which tests were suspect. A `CONCERNS` verdict does not change the winner, but the status becomes `SELECTED_REVIEW_CONCERNS` so a human reads the notes first.
- Extreme mode runs challenge waves against the incumbent on named axes and passes them to `evaluate_extreme_mode`. Repeated, non-novel or failed waves earn no credit. The "powered" flag is an execution-completeness proxy (checks and diagnostics all ran), not statistical power, and the result says so.
- Challenge-wave patches are scored by the same diagnostics as the original candidates. A wave is "powered" only when every diagnostic cell ran. If a wave replaces the incumbent, the reviewer looks at the new incumbent. A final `SELECTED_QUALITY_SHORTFALL` status means a winner exists but Extreme criteria were not met.
- `--check` replaces the configured checks for one task. The override is signed into the contract (`checks_source: override`), printed in `SUMMARY.md`, and a resume with different checks is refused.
- The team summary is journaled (`TEAM_DECISION`). Applying the winner still goes through `forgeproof apply` and a human.

**Lab (`forgeproof/local/lab.py`).**
- Each run appends an allowlisted record (no check output, keys or signatures) to `lab/trajectories.jsonl`.
- An editor agent reads those records and proposes one declarative skill. It is validated by `forgeproof.lab.skills` (no executable content, ReDoS-safe trigger, size cap, composition checks) and stays pending.
- Approval is an owner-signed record. The approver may not be a proposer seen in the trajectories, nor the editor model that proposed the skill. A trigger must pass a shape check (at most 6 multi-match repeats, no conditionals or back references) and finish a stress match on long adversarial inputs in a child process with a time limit, because CPython `re` has no match timeout. Skill matching at run time uses the same child process, and a timeout means the skill does not activate. A rejected proposal is shown its rejection reason and may correct once. Approved skills are re-verified on every use; tampered or revoked skills are ignored.
- Approved skills are injected into proposer prompts when their trigger matches the task.
- `forgeproof lab eval` runs each task with the library off and on and calls `evaluate_paired_arms` with its default thresholds. A promotion needs a measured gain across enough task families.

## Alternatives

Running candidates sequentially would be simpler but loses the independence evidence that parallel, separately prompted runs give. Ranking on latency would use more of the metrics but made ties depend on host load. Letting the reviewer break ties would turn an advisory role into a decision-maker.

## Consequences

- Candidates differ by model and strategy hint, but all route through one provider (Claude Agent). That is weaker independence than separate vendors. The `SearchAncestryStore` independence test sees different patches and strategy families; it does not prove different reasoning.
- A breaker sees one candidate's code, so it can be steered by text in that code. Its tests only rank, and a test counts only if another candidate passes it, so one breaker cannot reject a candidate by itself. A breaker test can still assert a detail the specification leaves open that one candidate happens to differ on; the saved tests let a human check that.
- Ranking on fewer validated failures, then on smaller patches, is a proxy. A smaller patch is not better code, and a candidate whose bug no test exposes can still win.
- The diagnostic author and the candidates can share a model. Candidate-blindness is enforced by what the author is shown, not by model choice.
- `skill_misused` is always false: local mode has no misuse detector. The incumbent arm equals the library-off arm because local mode has no frozen incumbent.
- Everything inherits ADR 0015's limits: subprocess isolation, procedural role separation.

- `forgeproof trace` summarizes every model call (role, model, duration, failures, peak concurrency) from `<git-dir>/forgeproof/trace.jsonl`. It records no prompt or output text.

## Validation

`tests/test_local_team.py` (fake roles on a real git repository: cross-testing picks the candidate that survives diagnostics, a validated breaker test ranks the broken candidate down, a test every candidate fails is suspect and not counted, reviewer concerns show in the status, one-candidate and identical-patch holds, ties without a selector, bad selector labels, reviewer model overlap, unreadable review, repeated Extreme wave) and `tests/test_local_lab.py` (allowlist, skill validation, approval, tamper, revoke, paired evaluation, missing runs). Live runs with Claude Agent through OpenCode are recorded in the [local setup guide](../local-setup.md). `scripts/bench_local.py` runs the task sets in `benchmarks/` and scores the delivered code with hidden tests that no role can see.
