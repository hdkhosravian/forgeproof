"""Helpers for the audit suites under benchmarks/<set>/audit/ (used only for scoring; no role ever sees them).

An audit script is run as `python audit_<id>.py` with SRC set to the scored tree's src/ directory. It groups checks:

    rules   one check per docstring rule (seeded property and differential checks against a known-good oracle)
    errors  the error contract: invalid inputs must raise the documented exception type, nothing else
    robust  time limits at sizes the docstring allows

Each check passes or fails as a whole (a rule with one counterexample fails). The script prints one line
`AUDIT_RESULT {json}` at the end; scripts/bench_local.py reads the last such line.
"""
from __future__ import annotations

import json
import os
import random
import signal
import subprocess
import sys
import time

SRC = os.environ["SRC"]
sys.path.insert(0, SRC)
SEED = 20261206


class _Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise _Timeout("time limit")


class Audit:
    def __init__(self, seed: int = SEED):
        self.groups: dict[str, dict[str, bool]] = {"rules": {}, "errors": {}, "robust": {}}
        self.notes: dict[str, str] = {}
        self.rng = random.Random(seed)

    def check(self, group: str, name: str, fn, timeout: float = 20.0) -> bool:
        """Run fn(); it fails the check by raising (AssertionError with a counterexample, or anything else).
        A per-check time limit applies (pure-Python loops are interrupted; a long C call is caught by the caller's
        overall timeout instead)."""
        old = signal.signal(signal.SIGALRM, _alarm)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            fn()
            ok = True
        except BaseException as error:  # noqa: BLE001 - candidate code may raise anything, even SystemExit
            if isinstance(error, KeyboardInterrupt):
                raise
            ok = False
            self.notes[f"{group}.{name}"] = f"{type(error).__name__}: {error}"[:300]
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
        self.groups[group][name] = ok
        return ok

    def rule(self, name: str, timeout: float = 20.0):
        return lambda fn: self.check("rules", name, fn, timeout)

    def error(self, name: str, timeout: float = 20.0):
        return lambda fn: self.check("errors", name, fn, timeout)

    def robust(self, name: str, timeout: float = 20.0):
        return lambda fn: self.check("robust", name, fn, timeout)

    def finish(self) -> None:
        sys.stdout.flush()
        print("AUDIT_RESULT " + json.dumps({**self.groups, "notes": self.notes}, sort_keys=True), flush=True)


def expect(got, want, what) -> None:
    if got != want:
        raise AssertionError(f"{what}: got {got!r}, want {want!r}")


def raises(fn, exc: type[BaseException] = ValueError, what: str = "") -> None:
    """fn() must raise `exc` (or a subclass). Returning normally or raising another type fails."""
    try:
        got = fn()
    except exc:
        return
    except Exception as error:  # noqa: BLE001
        raise AssertionError(f"{what}: raised {type(error).__name__}: {error!r:.120} instead of {exc.__name__}")
    raise AssertionError(f"{what}: returned {got!r:.120} instead of raising {exc.__name__}")


def timed_call(code: str, timeout: float) -> float:
    """Run `code` in a fresh interpreter with SRC importable; return seconds. Fails on timeout or error.
    Isolated so a slow C-level operation cannot hang the audit."""
    start = time.perf_counter()
    try:
        done = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {SRC!r})\n{code}"],
                              capture_output=True, text=True, timeout=timeout,
                              env={"PATH": os.environ.get("PATH", ""), "PYTHONHASHSEED": "0"})
    except subprocess.TimeoutExpired:
        raise AssertionError(f"over {timeout}s") from None
    if done.returncode != 0:
        raise AssertionError((done.stderr.strip().splitlines() or ["exit %d" % done.returncode])[-1][:200])
    return time.perf_counter() - start
