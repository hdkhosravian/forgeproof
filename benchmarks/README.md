# Local benchmarks

Two task sets for measuring Forgeproof local mode on real model routes (`scripts/bench_local.py`).

- `medium/`: 8 small modules with bugs. The task is to make each module follow its docstring.
- `hard/`: 6 stubs (cron schedule, expression evaluator, strict JSON parser, glob matcher, big-number arithmetic, line diff). The task is to implement each from its docstring.
- `expert/`: 6 harder stubs (semver ranges, an RRULE subset, unified-diff apply, a linear-time regex subset, RFC 3986 reference resolution, exact money formatting). Train tasks: `semver_range`, `rrule_expand`, `money_fmt`. Held tasks: `patch_apply`, `uri_resolve`, `regex_lite`.

Each set has:

- `repo/`: the starting repository, with only three weak visible tests per task. These are the owner's checks.
- `hidden/`: 10 to 20 strict tests per task. The proposer, the checks and every role are kept from seeing them. They are run afterwards to score the delivered code. Every expectation follows from the docstring.
- `audit/`: one audit suite per task for the quality score (below). Like the hidden tests, no role ever sees them.
- `ref/`: reference solutions. `python scripts/bench_local.py --set hard --self-check` confirms that every reference passes its hidden tests and scores 100, and that every starting module fails at least one hidden test.
- `tasks.json`: task ids, a short description used in the request text, the reference files, and the `train` or `held` phase.

The hidden tests are only as good as their reading of the docstrings. A first version of `medium/hidden/test_wrap.py` asserted behaviour the docstring did not state (whitespace-only lines as paragraph breaks); the docstring now states it. Breakers later found real spec violations the hidden tests missed; they are now covered (see Reference fixes below). Treat a hidden score as a lower bound on problems, not a verdict.

## Quality score

Hidden tests saturate: most runs pass all of them. `scripts/bench_local.py` therefore also gives every scored patch (each single run, each team candidate and the team winner) a score from 0 to 100, stored in `results.json`:

| Part | Weight | How |
|---|---|---|
| Hidden tests | 25 | pass fraction |
| Rule audit | 40 | `audit/audit_<id>.py`, `rules` group: one check per docstring rule, seeded property and differential checks against an oracle written from the docstring. A rule with any counterexample fails. |
| Error contract | 15 | `errors` group: invalid inputs, listed and seeded fuzz. Only the documented exception type passes. |
| Robustness | 10 | `robust` group: time limits at sizes the docstring allows, run in a fresh interpreter. Nothing beyond the spec is scored. |
| Static | 10 | the patch touches only `src/`, no `eval`/`exec`/`compile`/`__import__`, only standard-library imports, and no float where the task sets `"no_float"` |

Each part is a pass fraction. A patch that does not apply scores 0. `auditlib.py` holds the shared helpers; audits print one `AUDIT_RESULT` line. Fuzzing uses a fixed seed, so a score is reproducible on the same code. Memory is not limited.

Calibration: every reference must score 100 (checked by `--self-check`). The audit suites were also checked against hand-made buggy copies of each reference, and the archived Haiku and Sonnet `invoice` patches from an earlier breaker run score 63.6 and 61.1 (the Opus one 88.3).

Limits: the audit suites are written by us from our reading of each docstring and can be wrong, like the hidden tests. Ambiguous rules are left out rather than guessed. Robustness limits are generous, so only very slow code fails them.

## Reference fixes (2026-12-06)

Generated breaker tests found real docstring violations in four references: `money.py` and `invoice.py` lost precision past 28 digits and accepted `'1_0'`, `' 1'` and `'1e2'`; `wrap.py` split on a no-break space; `cronnext.py` accepted `ſun` (its `.upper()` is `SUN`) and raised `OverflowError` near year 9999. An audit author found that `ranges.py` returned before checking a malformed comparator that followed a failing one. The references are fixed, the hidden tests cover each finding, and the `money`, `invoice`, `wrap` and `cronnext` docstrings now state the rules explicitly (ASCII grammar, no precision limit, which characters are whitespace, ASCII names, the year-9999 end). Scores from before this change are not comparable.

