# Local setup for a real test run

This page sets up a developer machine to run the offline fixture slice for real: the controller socket, the replaced OpenCode composers, and the pinned OpenCode binary. It does not set up the assisted Haiku pilot, managed routes or any production installation.

## What runs where

The fixtures (build, verifier, controller socket peer identity) are Linux x86_64 only, so the supported local path runs them in a `linux/amd64` container (`docker/linux-test`: Python 3.12, node 20, `cryptography==50.0.0`). On Apple silicon the image runs under emulation, so the full suite takes about five minutes. The macOS host runs the controller transport tests and plugin flow tests natively with Python 3.12, but not the fixture build or verifier. A macOS OpenCode install is not qualified: `plugin/forgeproof/opencode-pin.json` has Linux x64 hashes only, and `install_trusted_user_deployment` refuses any platform without a pinned checksum.

## One-time setup

Needs Docker, the GitHub CLI (`gh`, logged in) and Python 3.12.

```sh
scripts/dev_setup.sh
```

It creates `.venv`, builds the `forgeproof-linux` image, and downloads the OpenCode v1.19.6 Linux x64 release into `.local/` (not committed). It stops unless the archive and the extracted binary match the hashes in the pin file. Re-running it changes nothing once everything is in place. Set `PYTHON312=/path/to/python3.12` if `python3.12` is not on `PATH`.

## Run the checks

```sh
scripts/run_linux_tests.sh                       # full suite; the two live PTY tests run when the binary exists
scripts/run_linux_tests.sh -p test_submit.py     # one module
python3 scripts/check_docs.py                    # documentation links and skill metadata
.venv/bin/python -m unittest discover -s tests -p test_socket_transport.py   # native macOS subset
```

Without the binary the two OpenCode PTY tests are reported as skipped. Four tests skip for external inputs when nothing is provided: the two PTY tests, the pinned Harness² source check (put the archive described in [the reproduction notes](reproductions/harness2.md) on `PYTHONPATH`) and the kernel fork-refusal check (needs a non-root uid).

## Drive the fixture controller by hand

Inside the container (or any Linux host with the project installed), using an owner-only directory:

```sh
docker run --rm -it --platform linux/amd64 -v "$PWD":/work forgeproof-linux sh -c '
  D=$(mktemp -d); chmod 700 $D
  python -m forgeproof.transport.fixture_server --socket $D/controller.sock --db $D/state.db --fake-attempt --fixture-store $D/store --pipeline &
  sleep 2
  python -m forgeproof.transport.cli --socket $D/controller.sock --timeout 120 submit --intent intent-1 \
    --request-json "{\"repository\":\"fixture\",\"text\":\"repair\",\"scope\":[\"next_integer.py\"],\"criteria\":[\"successor\"],\"route\":\"fake\"}"
  python -m forgeproof.transport.cli --socket $D/controller.sock status --task <result.task from the submit output>'
```

`--pipeline` makes a submit continue through build, verification and publication, and the submit reply then contains `pipeline.status` (`PUBLISHED_FIXTURE` on success). It needs `git` and takes a few seconds, hence `--timeout`. Without `--pipeline` a submit stops at the candidate. The fixture accepts only the synthetic repository, scope and fake route, with deterministic public test keys. See [the socket notes](fixture-socket.md) for the protocol and typed error codes and [the OpenCode fixture notes](fixture-opencode.md) for the plugin.

## Try the OpenCode plugin interactively

```sh
scripts/try_plugin.sh /path/to/any/project
```

The script starts the fixture server (with `--pipeline`) and the pinned OpenCode 1.19.6 Linux binary inside the container, with a throwaway HOME and config. The project directory is mounted read-only and only shown to OpenCode: the fixture accepts a synthetic task, not your repository. Type any text in the composer and press Enter twice, then use `/packet` in the session to fetch and verify the packet. Quit with Ctrl+C. Your real OpenCode configuration is not touched. The plugin is qualified on 1.19.6 only, not on OpenCode v2.

## Use it on a real repository

```sh
cd /path/to/your/repo
forgeproof init --command "python3 -m unittest" --scope "src/" --protect "tests/"
forgeproof run  --task "what to fix"                 # one proposer
forgeproof team --task "what to fix" --mode high     # three independent candidates, cross-tested, repaired, reviewed
forgeproof team --task "..." --models claude-agent/haiku --no-repair   # all candidates on one model, no repair round
forgeproof team --task "..." --mode extreme --waves 2
forgeproof status; forgeproof verify <packet>; forgeproof apply <packet>
forgeproof lab list | propose | approve <id> --reviewer <you> | eval --tasks tasks.json
```

Run `forgeproof setup-opencode` once. It installs the `forgeproof-worker` OpenCode agent (`forgeproof/local/opencode_worker.md`) that every role runs as. A non-interactive `opencode run` rejects any permission set to "ask", so without this agent a global `bash "*": "ask"` rule blocks every shell call and models cannot run tests.

**Security: model-run Python is not sandboxed.** The worker agent allows `python3 *` and `python *` and denies every other shell command, the network tools and directories outside the copy. Python itself is not contained: code a model runs has your user permissions. It can read credentials such as `~/.ssh` or tokens, write outside the throwaway copy, and open network connections. A model can be steered by text inside the repository or another agent's output. Use local mode only on repositories and tasks you trust. Run it under a separate low-privilege account or a VM if you need more. A sandboxed runner (for example macOS `sandbox-exec` around each model call) is not built yet.

**Lean model context.** Every model call runs with `HOME` set to `~/.cache/forgeproof/lean-home`. That home keeps your Claude login (keychain or credentials file) but has none of your personal Claude Code plugins, skills or MCP servers, and has no global OpenCode agents except `forgeproof-worker`. Through the `claude-agent` provider those add about 150K tokens to every model step. Measured on a one-line reply: 155K prompt tokens before, about 10K after. Over 100K tokens also moves Haiku to its long-prompt price tier. Set `FORGEPROOF_INHERIT_CONFIG=1` to use your full configuration instead.

**Tests in other languages.** Team roles write their own tests under `fp_diag/`; by default these are Python scripts run with `env PYTHONPATH=. python3 {test}` from the repository root, so they can import the repository's own package. Workspaces initialised before 2026-12-06 keep the old `python3 {test}`, which cannot import a package that is not installed; re-run `init --force` or set `--diagnostic-command`. For another language, set the test format and the command at init. `{test}` is `fp_diag/<file>` and `{name}` is that file name without extension, with non-word characters replaced by `_`. Example for a Rust crate:

```sh
forgeproof init --command "cargo test --offline -q" --scope src/ --protect tests/ \
  --diagnostic-command 'mkdir -p tests && cp {test} tests/{name}.rs && cargo test --offline -q --test {name}' \
  --diagnostic-style 'Rust integration test files with the .rs extension; each is compiled on its own as an integration test of this crate (use the crate by name, no main) and contains #[test] functions.' \
  --diagnostic-timeout 180
```

Owner checks run with a temporary `HOME`, so rustup may need `RUSTUP_HOME` and `CARGO_HOME` set in the command (`env RUSTUP_HOME=... CARGO_HOME=... cargo test ...`).

State lives under `.git/forgeproof`. Proposers, the diagnostic author, the breakers, the test critic, the selector and the reviewer all run through `opencode run`, so the model route is whatever OpenCode has (here `claude-agent/*`). Use `--check "<command>"` to replace the configured checks for one task.

`team` roles and their flags:

| Role | Flag | Default | Sees |
|---|---|---|---|
| Candidates (proposers) | `--models` (cycled over `--candidates`) | haiku, sonnet, opus | the task, in a throwaway copy |
| Diagnostic author | `--diagnostic-model`, `--no-diagnostics` | last `--models` entry | the base tree and the task |
| Breaker (one per candidate) | `--breaker-model`, `--no-breakers` | sonnet | one candidate applied |
| Test critic | `--critic-model`, `--no-critic` | sonnet | the base tree, the task and one test |
| Repair round | `--max-repairs` (default 3), `--no-repair` | on | the candidate's own model and strategy, plus its earlier patch and failing tests |
| Selector | `--selector-model` | `--reviewer-model` | the tied patches, in a copy of the base tree with each full diff under `.forgeproof/candidates/` |
| Reviewer | `--reviewer-model` (must differ from every candidate model) | fable | the winner's patch applied in a copy of the tree (full diff in `.forgeproof/patch.diff`), check result and failing validated tests |
| Extreme challenger | `--challenger-model` | last `--models` entry | the incumbent patch |

In extreme mode the challenge waves run only when there is doubt: no reviewer, a reviewer verdict other than ACCEPT, or a winner that fails validated tests. Otherwise the summary records `extreme.status: SKIPPED`. Pass `--always-challenge` to run them anyway. Breakers are skipped when every candidate makes the same change (ignoring whitespace) and passes every diagnostic test. Model variants use OpenCode's `#` suffix, for example `--models claude-agent/haiku#high`. The reviewer must use a different model from every candidate, so a Haiku-only team needs `--no-review`.

Generated tests are asked to hold one assertion each. A test counts when at least one candidate passes it, unless the critic marks it `INVALID` (then it never counts) or marks a test every candidate fails `VALID` (then it counts against all of them and drives repair). A repair replaces a candidate only when it passes the owner's checks and fails strictly fewer of the same tests. Candidates are ranked on those failures only; patch size is recorded but not ranked, and a tie goes to the selector. Limits: every role uses one provider and runs as a subprocess on this host, and the critic is a model that can be wrong. See [ADR 0015](adr/0015-local-real-use-mode.md) and [ADR 0016](adr/0016-local-teams-and-learning.md) for what this does and does not prove.

Live evidence (2026-12-05, small Python repository, Claude Agent through OpenCode; not a statistical result):

- `run`: a one-function bug was fixed, verified, applied. Effect `FIXED`.
- `team --mode high`, three candidates (haiku, sonnet, opus) on a two-bug task: all three verified (`FIXED`); the diagnostic author wrote 3 to 4 scripts; the reviewer (another model) answered `ACCEPT`; the smallest patch won. In a second run the diagnostics split the candidates (one script failed two of them), which changed the ranking inputs.
- `team --mode extreme --waves 2`: the challenger repeated the incumbent in wave 1 (no credit) and offered a different patch in wave 2 without a measured gain. The result was `QUALITY_SHORTFALL` (one axis covered, one missing), as the rules require.
- `lab propose` produced a valid skill from three recorded trajectories; it was approved by the owner; a self-approval attempt was refused.
- `lab eval`, four tasks in three families, library off versus on: every task passed in both arms, so no promotion (`insufficient_gain`). The tasks were too easy to show a gain. This is an honest negative, not a demonstration that the library helps.
- Tracked run (2026-12-06, `forgeproof trace`; a five-module repository with 10 bugs): 4 high-mode teams, 1 extreme-mode team, 1 skills-off versus skills-on evaluation. 46 model calls, none failed: 29 proposer calls (haiku 17, opus 7, sonnet 5), 5 diagnostic-author, 6 reviewer and 2 selector calls, 4 editor calls (2 skill proposals; the first was rejected by validation). At most 3 ran at once. 29 packets, all `PUBLISHED`, all pass `forgeproof verify`. The OpenCode log showed no error-level lines.
- The selector ran for real (2 ties, among candidates with identical scores). Extreme wave 1 found a smaller patch (20 lines against 22) and replaced the incumbent; the reviewer then re-reviewed it and said ACCEPT; the result stayed `SELECTED_QUALITY_SHORTFALL` because saturation credit resets when the incumbent changes.
- The first real skill proposal was refused by my own too-strict trigger rule (one repeat only), so the learning loop did not run until the rule was changed to a shape limit plus a child-process stress match. A skill was then proposed from 16 recorded runs, approved by the owner and injected into all 3 skills-on runs (`skill_used` true). Both arms passed 3 of 3, so there is no measurable gain and no promotion. The tasks are too easy for the models to need guidance; this run does not show the library helps.

Harder runs (2026-12-06, `scripts/bench_local.py`, task sets in `benchmarks/`; hidden tests score the delivered code and no role can see them):

- Hard set (six modules implemented from a stub and a docstring spec) and medium set (eight bug fixes): single Haiku runs and team winners passed every hidden test on 13 of 14 tasks. The one miss (`wrap`) was a mistake in the hidden test, which asserted behaviour the docstring did not state; the docstring now states it.
- Without breakers, diagnostic tests split candidates on one task (`bignum`: candidates at 17, 16 and 19 of 19 hidden tests had 1, 2 and 0 diagnostic failures, so the right one won). Two diagnostic tests failed every candidate and both were wrong, which is why such tests are now `suspect` and not counted.
- With breakers (four teams): breakers wrote 20 tests, and 10 of them split the candidates. Read by hand, 9 of those 10 expose real violations of the docstring that the hidden tests missed: on `invoice` two of three candidates lose precision on amounts over 28 digits or crash with `InvalidOperation`, and one accepts `'1_0'` as 1000. On `cronnext`, a candidate accepts the non-ASCII name `ſun` because `'ſun'.upper() == 'SUN'`. On `wrap`, a candidate treats a no-break space as a word separator. Without breakers, `invoice` would have picked the smallest patch, which is one of the broken ones; with breakers the only correct candidate won. The tenth test was a false positive: a diagnostic source scan banned the token `compile`, so it also rejected `re.compile`, which the spec allows. It did not change that winner.
- Probing the winners by hand outside the spec found two resource limits the specs do not set: `calc` evaluates `9^9^9` without a bound, and `bignum` multiplies 20,000-digit operands in more than 5 seconds. Neither is a spec violation.

### Benchmarks and the quality score

```sh
python scripts/bench_local.py --set expert --self-check                  # references: all hidden tests, quality 100
python scripts/bench_local.py --set expert --work /tmp/bench-expert      # full run (real model calls)
python scripts/bench_local.py --set expert --work /tmp/bench-expert --report
```

A full run uses haiku for every proposer (three team candidates with different strategies, singles, the extreme challenger, both library arms), opus for the diagnostic author, sonnet for breakers, the critic and the lab editor, and fable for the selector and reviewer. It runs a train phase (single and high team per task), a learn phase (skill proposal, a self-approval that must be refused, owner approval), a held phase (singles with skills off and on, high teams with repair, one extreme team) and `evaluate_library`. It then prints and saves `<work>/summary.json`: the `forgeproof trace` summary, the packet count and how many pass `verify_packet`, calls per role, and any expected role that never ran (the selector only runs on ties).

Each delivered patch gets a 0-100 quality score: hidden tests 25, audit rules 40, error contract 15, robustness at spec-allowed sizes 10, static checks 10. The audit suites live in `benchmarks/<set>/audit/` and no role sees them; see [benchmarks/README.md](../benchmarks/README.md). The audit suites are written by us from the docstrings and can be wrong too. `--report` prints the mean and minimum score per arm. No live run with the score has been recorded yet.

### Harness² harness learning (ADR 0017)

`forgeproof h2` runs the pinned upstream Harness² code unchanged ([ADR 0017](adr/0017-harness2-integration.md)). Harness² edits the eight-part OpenCode harness around the model, not the model itself. The eight parts are system prompt, guardrails, memory, tool guidance, subagents, skills, scripts and plugins. The upstream source must be extracted at `.local/harness2/src/harness2-<revision>`, or `FORGEPROOF_HARNESS2` must point to it (see [the reproduction notes](reproductions/harness2.md)). By default the improver and the solver both run on `claude-agent/haiku` in the lean home.

```sh
forgeproof h2 lab --tasks tasks.json --out /tmp/h2 --k 1                 # library on: task streams per domain
forgeproof h2 lab --tasks tasks.json --out /tmp/h2-off --k 1 --library-off  # matched arm
forgeproof h2 approve /tmp/h2/library/k1/agg/<domain>/harnesses/<task>/harness --reviewer you
forgeproof h2 approve <tree> --reviewer you --allow-code                 # when the tree adds or changes scripts/plugins
forgeproof team --task '...' --harness                                    # every proposer runs with the approved release
forgeproof h2 run --task '...'                                            # live: one Harness² step here, then the signed pipeline
```

`h2 run` works on the committed `HEAD`. It runs one upstream `run_task` at k=1, on top of the approved release or the base harness. If the chosen rollout fails the owner checks, it escalates once to `--k-max` (default 3), but only when at least half of `--budget-s` (default 3600) is left. The chosen patch then goes through the normal pipeline: contract, owner checks, signed packet, `verify`, `apply`. In this mode the improver may change only the prose of Markdown components. It may not touch scripts, plugins, subagents or frontmatter. Reflection writes only to the pending library under `.git/forgeproof/h2/pending`.

The task-set format is documented at the top of `forgeproof/h2/adapter.py`. Each task gives a repository, the task text, scope, owner checks and sealed tests. Sealed tests stay outside every workspace and are listed as upstream leak globs. They are used only for scoring. After the rollout, `.git` is restored from a snapshot taken before it. Only in-scope edits form the patch. Owner checks run on a fresh export with that patch applied, never in the agent's workspace. Any edit outside the scope fails the run. An adopted harness is only a library entry. It reaches real runs only after `h2 approve` signs it with the owner key. Tampered release files are refused. Code changes need `--allow-code`. Code means any non-Markdown file, any subagent definition, or any change to Markdown frontmatter, because skills and agents declare tools and permissions there.

Limits:
- Lab rollouts run model-written scripts and plugins with your user rights, in throwaway copies. Plugins load inside the OpenCode process, outside the worker's shell allowlist.
- Sealed-test counts are read from the output of the code under test. The expected count and the exit code bound them, but a patch could still forge a pass inside the test process.

Live evidence (2026-12-06, upstream two-task demo, Haiku as the improver):
- Both tasks completed.
- The editor found the planted script bug from the trajectory and fixed it.
- Reflection wrote one library entry per task. Each entry has a per-edit verdict table (helped / no observed effect) and a transferable lesson.
- About $0.11 at Haiku list prices. The largest prompt was 77K tokens.

The first run of this demo produced no lessons. The cause: upstream builds its own Vertex channel for selection and reflection unless `selector_prop` is passed. `h2 lab` now always passes it.

Lab evidence (2026-12-06, `hard` and `expert` Python sets, 6 tasks each, k=1, library on and off, Haiku for every role):
- Every adopted harness scored 1.0 on the sealed tests in all four arms (240 of 240 sealed tests).
- The unchanged base harness also scored 1.0 on every task. These sets are too easy for Haiku, so they cannot show whether the library helps.
- Reflection kept a lesson for 3 of 12 tasks. For the other 9 it returned `NO_ENTRY`, because the edits made no observable difference when the base already passed. This is the intended upstream behaviour.
- The four arms took 35 to 93 minutes each and ran in parallel. They cost about $1.62 in total at Haiku list prices. The largest prompt was 126K tokens, which is over the long-prompt tier.
- 16 probe rollouts never started because parallel threads raced on the lean home's temporary file. This is now fixed.

A task set that measures the library needs tasks where the base harness fails the sealed tests.

## Operator tools

`scripts/forgeproof_ops.py` has `keygen`, `install-trust-manifest`, `enroll-key`, `revoke-key`, `signoff`, `qualify-http` and `verify-packaging`. Custodian authentication is on by default: install the independently supplied trust manifest first, then every enroll and revoke needs a signed custodian request. Human gate sign-offs (`T040_ADR_REVIEW`, `T060_ASSISTED_PILOT`, `T102_A4_EXPERT`, `T106_RELEASE_MATRIX`) need the reviewer's own key, which this setup does not create.

## Still needed from you for a real pilot

The [backlog status](backlog-status.md) lists the external prerequisites: reviewer sign-offs, live provider credentials for any managed route, a verified macOS OpenCode checksum before a macOS install, and the owner decisions in the specification. Do not copy fixture settings into your real OpenCode configuration.
