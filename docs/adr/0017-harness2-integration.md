# ADR 0017: Upstream Harness² integration

- Status: Proposed
- Date: 2026-12-06
- Related: [ADR 0016](0016-local-teams-and-learning.md), [ADR 0012](0012-evaluation-custody.md), [ADR 0015](0015-local-real-use-mode.md), [Harness² reproduction](../reproductions/harness2.md), T004–T007

## Context

ADR 0016's lab turns run summaries into one declarative skill. The editor sees only outcome counts per strategy and the task text, never code, failing tests or reviews. In live runs the skill restated the task and showed no measurable effect.

Harness² (Google Research, pinned at revision `6868817518876de8fd170c6a8354daca273b6191`) improves the whole harness around a fixed model at two levels:
- Per task, Propose–Probe–Compose. An editor proposes evidence-grounded edits to an eight-part harness tree (system prompt, guardrails, memory, tool guidance, subagents, skills, scripts, plugins). Each edited harness is probed by running it on the same task, and a composer builds a refined harness from the contrast between runs.
- Across tasks, a per-domain library. Reflection records the adopted harness and one evidence-supported lesson, and later tasks in that domain read the library before editing.

The upstream editor defaults to the executor model, and the reported gains came from Flash-class models improving their own harness. The pinned upstream suite passes on macOS with Python 3.12 (70 tests, and the two-task demo in both modes).

The owner asked for the full upstream method, with no re-implementation, inside Forgeproof's existing architecture, so that low-cost models give strong results. Owner decisions (2026-12-06):
- Run both the offline lab and a live per-task step.
- Use the learned harness in Forgeproof runs only.
- Allow scripts and plugins behind owner approval.
- Spend at most about $3 and 60 minutes per live task.

## Decision

Run the pinned upstream modules unchanged and add only the seams they define. The code is in `forgeproof/h2/`.
- **Upstream code.** `core.schedule` (`run_task`, `run_domain`), `core.recursion`, `core.selection` (selection and reflection), `core.library`, `core.context` (evidence tree, leak and grader tripwires), `core.prompts`, `core.tree` (harness validation), `substrate.opencode` (surface and trajectory renderer) and the JobBench OpenCode renderer (`render_opencode_tree`). `forgeproof.h2.load_upstream` imports them from the pinned tree, and refuses another copy that is already imported.
- **Model channel.** `ForgeproofChannel` subclasses the upstream `Proposer`. It keeps the cache, retries, harvest and audit trail, and replaces only `env()` and the OpenCode transport:
  - It runs the installed `opencode` with the `forgeproof-h2-editor` agent, which may edit the session copy and run Python, and nothing else.
  - The default model is `claude-agent/haiku`.
  - It uses the lean home (ADR 0015 setup: no inherited keys, no personal plugins or MCP servers).
  - Calls are recorded in `forgeproof trace` as role `h2-improver`.
  - Upstream's Vertex settings and its bun build of a pinned OpenCode checkout are not used; that checkout's patch only pins a dependency and lists effort levels.
- **Benchmark adapter.** `ForgeproofAdapter` implements the upstream `BenchmarkAdapter`.
  - A task names a repository snapshot, the task text, the owner checks and the sealed tests.
  - The domain is set by the task set, for example a repository or a language area.
  - `execute` renders the harness into the workspace with the upstream renderer, runs `forgeproof-worker` on the configured model, removes the rendered harness paths from the patch, and runs the owner checks and any diagnostic tests.
  - The trajectory is the OpenCode event stream rendered by upstream. The deliverable is the patch plus the visible check output.
  - `score` runs only the sealed tests.
  - The sealed paths are `leak_globs`, so the upstream tripwires stop them from reaching an editor.
- **Base harness.** The tree is filled from:
  - the worker rules and proposer exactness rules (system prompt);
  - generic coding guardrails;
  - the target repository's own `AGENTS.md` or rules, when present (memory);
  - tool guidance.

  Subagents, skills, scripts and plugins start empty.
- **Lab.** `run_domain` runs task streams per domain with the library threaded forward. Every promotion is measured against a matched library-off arm (`evaluate_paired_arms`, as in ADR 0012). An adopted harness becomes a release only after an owner-signed approval. A release containing a new or changed script or plugin needs that approval before it runs on a real repository.
- **Live.** Every `forgeproof h2 run` task:
  1. runs one upstream `run_task` step on top of the current approved release, with k=1 by default and k up to 3 when the base rollout fails the owner checks or diagnostics, inside the configured budget;
  2. puts the selected patch through the full ADR 0015/0016 pipeline (signed contract, breakers, critic, repair, reviewer on a different model, packet, verify, human apply).

  Live reflection writes only to a pending library. The approved release never changes during a live run.

## Alternatives

Re-implementing Propose–Probe–Compose inside Forgeproof would give tighter control, but it would drift from the published method and lose the upstream tests. Using the upstream `claude_cli` channel would avoid the editor agent, but it hardcodes Vertex and would load the user's full Claude Code configuration (about 90K tokens per call). Running the pinned OpenCode checkout through bun would match upstream exactly, but the pinned version has no Claude Agent provider. Disabling plugins would remove the only component that acts inside the tool loop; the owner chose an approval gate instead.

## Consequences

- Haiku runs every Harness² role. Whether a Haiku editor improves coding harnesses is not yet measured. The lab's library-off arm decides it, and only the editor moves to a stronger model if it does not.
- Scripts run as `python3` (an existing risk, see the local setup guide). Plugins are TypeScript loaded inside the OpenCode process, outside the worker's shell allowlist, with the user's rights. Lab probes run them in throwaway copies. No script or plugin reaches a real repository without owner approval.
- An editor prompt over 100K tokens moves Haiku to its long-prompt tier, so token counts per call are recorded and checked.
- Every role still uses one provider through one host, as ADR 0016 records.
- The ADR 0016 skill lab stays for compatibility but is no longer the learning path.

## Validation

- **Done.** The upstream suite and demo pass on macOS with Python 3.12.
- **Channel (done 2026-12-06).** The upstream demo adapter (`run_domain`, two tasks, parallel mode, k=1) ran with a real `claude-agent/haiku` editor through `ForgeproofChannel`. Both tasks completed in 184 s with 6 editor calls (one retried) and 49 model steps. The largest prompt was 26K tokens, and the estimated cost at Haiku list prices was $0.03. In its first edit, the editor found the demo's planted script bug (negative amounts dropped) from the trajectory and fixed it. In that run, selection and reflection fell back to an upstream Vertex `Proposer`, because `selector_prop` was not passed. As a result no lesson was distilled. After the fix, a rerun with Haiku reflecting wrote one library entry per task. Each entry has a per-edit verdict table and a transferable lesson. That rerun took 352 s and cost about $0.11, and the largest prompt was 77K tokens.
- **Release gate (done, unit tests).** `forgeproof h2 approve` signs a harness tree with the owner key. `release.current` refuses tampered files. Code changes need `--allow-code`. Code means any non-Markdown file, any subagent definition, or any change to Markdown frontmatter, because skills and agents declare tools and permissions there. `run --harness` and `team --harness` render the release into each proposer copy after the base commit, and remove it before the diff. The adapter restores `.git` from a snapshot taken before the rollout. It builds the patch from in-scope paths only, and runs the owner checks on a fresh export with that patch applied. Any edit outside the scope fails the run. A forged pass count is capped by the expected count and the exit code.
- **Adapter unit tests (done, fake launcher).** `tests/test_h2.py` covers tree validation, harness paths (`AGENTS.md`, `.opencode/`) kept out of the patch even when the worker writes there, sealed tests absent from task sources and caught by the leak tripwire, scoring with sealed tests, and idempotent `execute` by run id.
- **Live step (done, unit tests).** `forgeproof h2 run` submits the chosen patch through `engine.run_task`, and the packet verifies. It escalates once when k=1 fails the checks, and never publishes a failing patch. The frozen code policy returns actionable retry feedback to the improver. Reflection goes to the pending library only.
- **First real task (done 2026-12-06).** One `run_task` at k=1 on a sealed Rust task (`lsm`). It took 897 s, 4 rollouts and 3 editor calls, and cost about $0.10 to $0.23. Every rollout passed all 17 sealed tests, including the base harness, so the task cannot tell harnesses apart. The editor added tool guidance on refused piped shell calls.
- **Lab streams (run 2026-12-06, not decisive).** The `hard` and `expert` Python sets (6 tasks each) ran at k=1 with the library on and off, in parallel, Haiku in every role.
  - Results: every adopted harness and every base harness scored 1.0 on the sealed tests.
  - Reflection kept a lesson for 3 of 12 tasks and returned `NO_ENTRY` for 9, because no edit made an observable difference.
  - Cost: about $1.62 in total, with 35 to 93 minutes per arm. The largest prompt was 126K tokens.
  - A lean-home race stopped 16 probe rollouts from starting. It is now fixed.

  The paired comparison is still open: it needs a task set where the base harness fails the sealed tests. No release has been promoted.
- **Fair-grader lab (run 2026-12-06, leans positive, not significant).** On a `sqlparse` task set where the base harness fails (4 of 8 hard rollouts pass), the final harness passed 7 of 8. Library on against off: 12 of 16 hard rollouts against 9 of 16, and 2 of 2 streams all-pass against 1 of 2. One run per arm.
- **Regex engine comparison (run 2026-12-07, one run each).** A sealed Rust task: a Pike VM regex engine with captures, leftmost-first, `find_iter` rules and linear time, scored on 393 capture cases, 133 `find_iter` cases and 17 test functions, plus robustness extras (50 000-deep nesting, `((a{1000}){1000}){1000}`). Costs are list prices from OpenCode token counts, with Haiku's long-prompt tier applied per step.

  | Run | Hidden tests | Robustness | Cost | Wall | Code-read score |
  |---|---|---|---|---|---|
  | `team --mode extreme`, Haiku 5.5 high in every role (`--no-review`) | all pass | deep nesting safe; size blow-up hangs | $2.39 | 60 min | 92 |
  | `team --mode extreme`, default mixed models | all pass | deep nesting overflows | $4.25 | 19 min | 90 |
  | `h2 run`, Haiku 5.5 high | 1 of 17 functions fails (`[a-\d]` accepted) | deep nesting overflows | $0.47 | 32 min | 84 |
  | one Sonnet 5.5 high agent | 386/394, 129/133, 14 of 17 functions | deep nesting overflows | $0.52 | 2 min | 74 |

  In the Haiku-only team run, all three candidates already passed the hidden tests. Haiku breakers found the deep-nesting stack overflow, the Haiku critic judged those tests valid and one unclear test invalid, and repair fixed all three candidates. The two challenge waves found nothing better, as in the mixed run. Repair also made one candidate worse on a hand test (`[a-\d]`), but the selector chose another. The Haiku-only status is `SELECTED_QUALITY_SHORTFALL` by design, because no independent reviewer exists. The runs used code from before commit 27ff10c; neither change applies to a run without a reviewer.
