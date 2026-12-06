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
- `SearchAncestryStore` records eligible candidates and `evaluate_quality_mode` ranks them (diagnostic failures, then patch size). Wall-clock time is recorded but not ranked, because it is host noise. High mode needs at least two verified, design-independent candidates, else `HOLD_INSUFFICIENT_ALTERNATIVES`. A tie ends in `REASONED_TIE` and selects nothing unless a selector agent names one of the tied candidates. An unparseable selector or reviewer reply never selects or approves.
- The reviewer is advisory, runs with no candidate patch authority, and is refused (`SELF_APPROVAL`) when its model equals any candidate's model.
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
- The diagnostic author and the candidates can share a model. Candidate-blindness is enforced by what the author is shown, not by model choice.
- `skill_misused` is always false: local mode has no misuse detector. The incumbent arm equals the library-off arm because local mode has no frozen incumbent.
- Everything inherits ADR 0015's limits: subprocess isolation, procedural role separation.

- `forgeproof trace` summarizes every model call (role, model, duration, failures, peak concurrency) from `<git-dir>/forgeproof/trace.jsonl`. It records no prompt or output text.

## Validation

`tests/test_local_team.py` (fake roles on a real git repository: cross-testing picks the candidate that survives diagnostics, one-candidate and identical-patch holds, ties without a selector, bad selector labels, reviewer model overlap, unreadable review, repeated Extreme wave) and `tests/test_local_lab.py` (allowlist, skill validation, approval, tamper, revoke, paired evaluation, missing runs). Live runs with Claude Agent through OpenCode are recorded in the [local setup guide](../local-setup.md).
