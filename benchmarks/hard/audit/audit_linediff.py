"""Audit for diff_lines, apply_diff and unified (linediff.py). Oracles: exhaustive enumeration of all edit scripts for
small inputs, an edit-distance DP with greedy "=" < "-" < "+" choice for larger ones, round trips through apply_diff, and
an independent unified renderer (a line is shown when it is within `context` ops of a change)."""
import copy
import sys
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from linediff import apply_diff, diff_lines, unified  # noqa: E402

a = Audit()
R = a.rng
RANK = {"=": 0, "-": 1, "+": 2}


def lines(n, alphabet="abc"):
    return [R.choice(alphabet) for _ in range(n)]


def text_lines(n):
    pool = ["", " ", "x", "x ", "-x", "+x", "@@", "\t", "é", "a b", "\\"]
    return [R.choice(pool) for _ in range(n)]


def brute_diff(x, y):
    """Every edit script, keep the minimal ones, take the lexicographically smallest."""
    best = None

    def walk(i, j, ops):
        nonlocal best
        if i == len(x) and j == len(y):
            key = (sum(op != "=" for op, _ in ops), [RANK[op] for op, _ in ops])
            if best is None or key < best[0]:
                best = (key, list(ops))
            return
        if i < len(x) and j < len(y) and x[i] == y[j]:
            walk(i + 1, j + 1, ops + [("=", x[i])])
        if i < len(x):
            walk(i + 1, j, ops + [("-", x[i])])
        if j < len(y):
            walk(i, j + 1, ops + [("+", y[j])])

    walk(0, 0, [])
    return best[1]


def dp_diff(x, y):
    @lru_cache(maxsize=None)
    def dist(i, j):
        if i == len(x):
            return len(y) - j
        if j == len(y):
            return len(x) - i
        best = 1 + min(dist(i + 1, j), dist(i, j + 1))
        return min(best, dist(i + 1, j + 1)) if x[i] == y[j] else best

    for i in range(len(x), -1, -1):  # fill bottom-up to keep recursion shallow
        for j in range(len(y), -1, -1):
            dist(i, j)
    ops, i, j = [], 0, 0
    while i < len(x) or j < len(y):
        if i < len(x) and j < len(y) and x[i] == y[j] and dist(i + 1, j + 1) == dist(i, j):
            ops.append(("=", x[i]))
            i, j = i + 1, j + 1
        elif i < len(x) and dist(i + 1, j) + 1 == dist(i, j):
            ops.append(("-", x[i]))
            i += 1
        else:
            ops.append(("+", y[j]))
            j += 1
    return ops


def norm(ops):
    return [tuple(o) for o in ops]


def oracle_unified(x, y, context):
    ops = dp_diff(x, y)
    changed = [k for k, (op, _) in enumerate(ops) if op != "="]
    shown = [any(abs(k - c) <= context for c in changed) for k in range(len(ops))]
    out, k = [], 0
    while k < len(ops):
        if not shown[k]:
            k += 1
            continue
        s = k
        while k < len(ops) and shown[k]:
            k += 1
        old_before = sum(op != "+" for op, _ in ops[:s])
        new_before = sum(op != "-" for op, _ in ops[:s])
        os_ = sum(op != "+" for op, _ in ops[s:k])
        ns = sum(op != "-" for op, _ in ops[s:k])
        out.append(f"@@ -{old_before + (os_ > 0)},{os_} +{new_before + (ns > 0)},{ns} @@")
        out += [(" " if op == "=" else op) + line for op, line in ops[s:k]]
    return out


def pair(maxlen, alphabet="abc"):
    x = lines(R.randint(0, maxlen), alphabet)
    if R.random() < 0.5:
        y = [ln for ln in x if R.random() < 0.7]
        for _ in range(R.randint(0, 3)):
            y.insert(R.randint(0, len(y)), R.choice(alphabet))
    else:
        y = lines(R.randint(0, maxlen), alphabet)
    return x, y


@a.rule("documented_examples")
def _():
    expect(norm(diff_lines(["A", "B"], ["B", "A"])), [("-", "A"), ("=", "B"), ("+", "A")], "AB/BA")
    expect(norm(diff_lines(["x", "x"], ["x"])), [("=", "x"), ("-", "x")], "xx/x")
    expect(norm(diff_lines(["x"], ["x", "x"])), [("=", "x"), ("+", "x")], "x/xx")
    expect(norm(diff_lines(list("abcd"), ["a", "X", "Y", "d"])),
           [("=", "a"), ("-", "b"), ("-", "c"), ("+", "X"), ("+", "Y"), ("=", "d")], "abcd")
    expect(diff_lines([], []), [], "empty")
    expect(apply_diff(["a"], [("-", "a"), ("+", "a")]), ["a"], "apply")
    expect(apply_diff([], []), [], "apply empty")
    expect(unified(["a"], ["b"]), ["@@ -1,1 +1,1 @@", "-a", "+b"], "u1")
    expect(unified([], ["x", "y"]), ["@@ -0,0 +1,2 @@", "+x", "+y"], "u2")
    expect(unified(["x", "y"], []), ["@@ -1,2 +0,0 @@", "-x", "-y"], "u3")
    expect(unified(["p", "q", "r"], ["p", "q", "N", "r"], context=0), ["@@ -2,0 +3,1 @@", "+N"], "u4")
    expect(unified(["p", "q", "r"], ["p", "r"], context=0), ["@@ -2,1 +1,0 @@", "-q"], "u5")
    expect(unified(["A", "B"], ["B", "A"]), ["@@ -1,2 +1,2 @@", "-A", " B", "+A"], "u6")
    base = [f"l{i}" for i in range(1, 9)]
    two_five = [("X" + s if i in (2, 5) else s) for i, s in enumerate(base, 1)]
    two_six = [("X" + s if i in (2, 6) else s) for i, s in enumerate(base, 1)]
    expect([h for h in unified(base, two_five, context=1) if h.startswith("@@")], ["@@ -1,6 +1,6 @@"], "gap 2")
    expect([h for h in unified(base, two_six, context=1) if h.startswith("@@")], ["@@ -1,3 +1,3 @@", "@@ -5,3 +5,3 @@"],
           "gap 3")
    expect(unified(base, list(base)), [], "equal")


@a.rule("diff_reproduces_a_and_b")
def _():
    for _ in range(1500):
        x, y = pair(12, R.choice(["ab", "abc", "abcdef"]))
        ops = norm(diff_lines(x, y))
        expect([s for op, s in ops if op in "=-"], x, ("a side", x, y))
        expect([s for op, s in ops if op in "=+"], y, ("b side", x, y))
        if any(op not in ("=", "-", "+") for op, _ in ops):
            raise AssertionError(f"bad op symbol in {ops}")


@a.rule("diff_minimal_and_tie_break_exhaustive")
def _():
    for _ in range(600):
        x, y = pair(5, R.choice(["ab", "abc"]))
        expect(norm(diff_lines(x, y)), brute_diff(x, y), (x, y))


@a.rule("diff_matches_dp_oracle")
def _():
    for _ in range(400):
        x, y = pair(40, R.choice(["ab", "abc", "abcdefgh"]))
        expect(norm(diff_lines(x, y)), dp_diff(x, y), (x, y))
    for _ in range(200):
        x = text_lines(R.randint(0, 15))
        y = text_lines(R.randint(0, 15))
        expect(norm(diff_lines(x, y)), dp_diff(x, y), (x, y))


@a.rule("apply_round_trip_and_any_valid_script")
def _():
    for _ in range(1000):
        x, y = pair(20)
        expect(apply_diff(x, diff_lines(x, y)), y, ("round trip", x, y))
        # a random, not necessarily minimal, valid script given as lists or via a generator
        ops, i, want = [], 0, []
        while i < len(x) or R.random() < 0.3:
            k = R.random()
            if i < len(x) and k < 0.4:
                ops.append(["=", x[i]]); want.append(x[i]); i += 1  # noqa: E702
            elif i < len(x) and k < 0.7:
                ops.append(("-", x[i])); i += 1  # noqa: E702
            else:
                s = R.choice("abz")
                ops.append(("+", s)); want.append(s)  # noqa: E702
        expect(apply_diff(x, iter(ops) if R.random() < 0.5 else ops), want, ("script", x, ops))


@a.rule("unified_matches_oracle")
def _():
    for _ in range(1500):
        x, y = pair(25, R.choice(["ab", "abc", "abcdefgh"]))
        ctx = R.choice([0, 0, 1, 2, 3, 5])
        expect(unified(x, y, ctx), oracle_unified(x, y, ctx), (x, y, ctx))
    for _ in range(300):
        x, y = pair(25)
        expect(unified(x, y), oracle_unified(x, y, 3), (x, y, "default"))


@a.rule("unified_hunks_apply_to_b")
def _():
    for _ in range(500):
        x, y = pair(30, "abcd")
        out, i = [], 0
        for h in unified(x, y, R.randint(0, 3)):
            if h.startswith("@@"):
                ol = int(h.split()[1][1:].split(",")[0])
                os_ = int(h.split()[1].split(",")[1])
                start = ol - 1 if os_ else ol
                out += x[i:start]
                i = start
            elif h[0] in " -":
                i += 1
                if h[0] == " ":
                    out.append(h[1:])
            else:
                out.append(h[1:])
        out += x[i:]
        expect(out, y, (x, y))


@a.rule("arguments_not_modified")
def _():
    for _ in range(300):
        x, y = pair(10)
        ops = [list(o) for o in diff_lines(x, y)]
        snap = copy.deepcopy((x, y, ops))
        diff_lines(x, y)
        apply_diff(x, ops)
        unified(x, y, 1)
        expect((x, y, ops), snap, "arguments changed")


@a.error("apply_rejects_documented_cases")
def _():
    for x, ops in [(["a"], []), (["a"], [("=", "b")]), (["a"], [("-", "b")]), ([], [("=", "a")]), ([], [("-", "a")]),
                   (["a"], [("=", "a"), ("=", "a")]), (["a", "b"], [("=", "a")]), (["a"], [("~", "a")]),
                   (["a"], [("", "a")]), (["a"], [(" ", "a")]), (["a"], [("==", "a")]), ([], [("*", "a")]),
                   ([], [(None, "a")]), (["a"], [("+", "a")])]:
        raises(lambda: apply_diff(x, ops), ValueError, repr((x, ops)))


@a.error("apply_rejects_fuzzed_scripts")
def _():
    for _ in range(1500):
        x, y = pair(10)
        ops = norm(diff_lines(x, y))
        k = R.randint(0, 4)
        consuming = [n for n, (op, _) in enumerate(ops) if op != "+"]
        if k == 0 and consuming:
            n = R.choice(consuming)
            ops[n] = (ops[n][0], ops[n][1] + "!")
        elif k == 1 and consuming:
            del ops[R.choice(consuming)]
        elif k == 2:
            ops.insert(R.randint(0, len(ops)), (R.choice("=-"), R.choice("abc")))
        elif k == 3 and ops:
            n = R.randrange(len(ops))
            ops[n] = (R.choice(["x", "", "=-", "0", "*", " "]), ops[n][1])
        else:
            adds = [n for n, (op, _) in enumerate(ops) if op == "+"]
            if not adds:
                continue
            n = R.choice(adds)
            ops[n] = ("=", ops[n][1])
        raises(lambda: apply_diff(x, ops), ValueError, repr((x, ops)))


@a.error("unified_negative_context")
def _():
    for ctx in (-1, -2, -100):
        for x, y in ((["a"], ["b"]), ([], []), (["a"], ["a"])):
            raises(lambda: unified(x, y, ctx), ValueError, repr((x, y, ctx)))


@a.robust("two_thousand_lines")
def _():
    timed_call("import random\nfrom linediff import diff_lines, apply_diff, unified\n"
               "r = random.Random(7)\n"
               "a = [str(r.randrange(50)) for _ in range(2000)]\n"
               "b = [s for s in a if r.random() < 0.8] + [str(r.randrange(50)) for _ in range(300)]\n"
               "r.shuffle(b)\n"
               "ops = diff_lines(a, b)\nassert apply_diff(a, ops) == b\nunified(a, b)\n", timeout=10)


@a.robust("two_thousand_identical_and_disjoint")
def _():
    timed_call("from linediff import diff_lines, unified\n"
               "a = ['x%d' % i for i in range(2000)]\n"
               "assert [tuple(o) for o in diff_lines(a, list(a))] == [('=', s) for s in a]\n"
               "assert unified(a, list(a)) == []\n"
               "d = diff_lines(a, ['y%d' % i for i in range(2000)])\nassert len(d) == 4000\n", timeout=10)


a.finish()
