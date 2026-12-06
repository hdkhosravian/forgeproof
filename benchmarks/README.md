# Local benchmarks

Two task sets for measuring Forgeproof local mode on real model routes (`scripts/bench_local.py`).

- `medium/`: 8 small modules with bugs. The task is to make each module follow its docstring.
- `hard/`: 6 stubs (cron schedule, expression evaluator, strict JSON parser, glob matcher, big-number arithmetic, line diff). The task is to implement each from its docstring.

Each set has:

- `repo/`: the starting repository, with only three weak visible tests per task. These are the owner's checks.
- `hidden/`: 10 to 20 strict tests per task. The proposer, the checks and every role are kept from seeing them. They are run afterwards to score the delivered code. Every expectation follows from the docstring.
- `ref/`: reference solutions. `python scripts/bench_local.py --set hard --self-check` confirms that every reference passes its hidden tests and every starting module fails them.
- `tasks.json`: task ids, a short description used in the request text, the reference files, and the `train` or `held` phase.

The hidden tests are only as good as their reading of the docstrings. A first version of `medium/hidden/test_wrap.py` asserted behaviour the docstring did not state (whitespace-only lines as paragraph breaks); the docstring now states it. Breakers later found real spec violations (precision over 28 digits, non-ASCII cron names) that these hidden tests do not cover. Treat a hidden score as a lower bound on problems, not a verdict.
