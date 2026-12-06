"""Audit for merge_intervals (intervals.py). Oracle: brute-force coverage on doubled integer coordinates."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from intervals import merge_intervals  # noqa: E402

a = Audit()
R = a.rng


def oracle(intervals):
    # doubled coordinates: touching pairs share a point, a gap of one unit leaves an uncovered odd point
    covered = sorted({p for s, e in intervals for p in range(2 * s, 2 * e + 1)})
    out = []
    for p in covered:
        if out and p == out[-1][1] + 1:
            out[-1][1] = p
        else:
            out.append([p, p])
    return [[s // 2, e // 2] for s, e in out]


def random_intervals(n, lo=-20, hi=20, span=8):
    out = []
    for _ in range(n):
        s = R.randint(lo, hi)
        out.append([s, s + R.randint(0, span)])
    return out


@a.rule("merges_overlapping_unsorted_nested")
def _():
    for _ in range(2000):
        xs = random_intervals(R.randint(0, 10))
        expect(merge_intervals(copy.deepcopy(xs)), oracle(xs), xs)


@a.rule("touching_intervals_merge")
def _():
    for xs, want in [([[1, 2], [2, 3]], [[1, 3]]), ([[2, 3], [1, 2]], [[1, 3]]), ([[0, 0], [0, 5]], [[0, 5]]),
                     ([[1, 2], [3, 4]], [[1, 2], [3, 4]]), ([[5, 5], [5, 5]], [[5, 5]]), ([[1, 4], [4, 4]], [[1, 4]])]:
        expect(merge_intervals(xs), want, xs)
    for _ in range(500):
        s, m, e = sorted(R.sample(range(-50, 50), 3))
        expect(merge_intervals([[m, e], [s, m]]), [[s, e]], (s, m, e))


@a.rule("empty_input_gives_empty_list")
def _():
    expect(merge_intervals([]), [], "[]")


@a.rule("returns_new_lists")
def _():
    for _ in range(300):
        xs = random_intervals(R.randint(1, 8))
        out = merge_intervals(xs)
        ids = {id(x) for x in xs}
        for item in out:
            if type(item) is not list or id(item) in ids:
                raise AssertionError(f"item {item!r} is not a new list for input {xs!r}")
    single = [[1, 2]]
    out = merge_intervals(single)
    if out[0] is single[0]:
        raise AssertionError("single interval returned the input item itself")


@a.rule("input_never_modified")
def _():
    for _ in range(500):
        xs = random_intervals(R.randint(1, 10))
        before = copy.deepcopy(xs)
        items = list(xs)
        out = merge_intervals(xs)
        expect(xs, before, "input list changed")
        if any(x is not y for x, y in zip(xs, items)):
            raise AssertionError(f"input order/identity changed: {before!r}")
        for item in out:  # mutating the result must not reach the input
            item[0] -= 1000
        expect(xs, before, "input aliased by result")


@a.error("start_greater_than_end_raises")
def _():
    for xs in ([[2, 1]], [[0, 5], [3, 2]], [[1, 2], [5, -5], [7, 8]], [[0, -1]]):
        raises(lambda: merge_intervals(copy.deepcopy(xs)), ValueError, repr(xs))


@a.error("fuzzed_bad_pair_raises")
def _():
    for _ in range(500):
        xs = random_intervals(R.randint(0, 8))
        s = R.randint(-20, 20)
        xs.insert(R.randint(0, len(xs)), [s, s - R.randint(1, 10)])
        raises(lambda: merge_intervals(copy.deepcopy(xs)), ValueError, repr(xs))


@a.robust("merge_200000_intervals")
def _():
    timed_call("import random\nfrom intervals import merge_intervals\nr = random.Random(1)\n"
               "xs = [[s, s + r.randint(0, 5)] for s in (r.randint(0, 10**7) for _ in range(200000))]\n"
               "out = merge_intervals(xs)\nassert out and out == sorted(out)", timeout=10)


a.finish()
