"""Audit for satisfies (ranges.py). Oracle: tuple comparison with caret/tilde bounds written out from the docstring."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from ranges import satisfies  # noqa: E402

a = Audit()
R = a.rng
OPS = {">=": lambda v, x: v >= x, ">": lambda v, x: v > x, "<=": lambda v, x: v <= x, "<": lambda v, x: v < x,
       "=": lambda v, x: v == x, "": lambda v, x: v == x}


def caret_hi(x):
    if x[0]:
        return (x[0] + 1, 0, 0)
    if x[1]:
        return (0, x[1] + 1, 0)
    return (0, 0, x[2] + 1)


def holds(v, comp):
    op, x = comp
    if op == "*":
        return True
    if op == "^":
        return x <= v < caret_hi(x)
    if op == "~":
        return x <= v < (x[0], x[1] + 1, 0)
    return OPS[op](v, x)


def vtext(v):
    return ".".join(map(str, v))


def rand_v(top=12):
    pick = lambda: R.choice([0, 0, 1, 2, R.randint(0, top), R.randint(0, top), R.randint(9, 11), 100])  # noqa: E731
    return (pick(), pick(), pick())


def near(x):
    """A version at or next to x, to hit the bounds."""
    v = list(x)
    i = R.randrange(3)
    v[i] = max(0, v[i] + R.choice([-1, 0, 0, 1]))
    if R.random() < 0.3 and i < 2:
        v[i + 1:] = [R.choice([0, 9, 10]) for _ in range(2 - i)]
    return tuple(v)


def rand_comp(ops):
    op = R.choice(ops)
    return (op, None) if op == "*" else (op, rand_v())


def ctext(comp):
    return "*" if comp[0] == "*" else comp[0] + vtext(comp[1])


def check_single(ops, n):
    for _ in range(n):
        comp = rand_comp(ops)
        v = near(comp[1]) if comp[1] and R.random() < 0.7 else rand_v()
        expect(satisfies(vtext(v), ctext(comp)), holds(v, comp), (vtext(v), ctext(comp)))


@a.rule("comparison_operators_numeric")
def _():
    check_single([">=", ">", "<=", "<", "="], 4000)
    for v, r, want in [("1.10.0", ">1.9.0", True), ("1.9.0", "<1.10.0", True), ("10.0.0", ">=9.0.0", True),
                       ("0.0.10", "<=0.0.9", False), ("2.0.0", "<10.0.0", True), ("1.2.10", "=1.2.10", True)]:
        expect(satisfies(v, r), want, (v, r))


@a.rule("bare_version_means_equal")
def _():
    check_single([""], 1500)
    expect(satisfies("1.2.3", "1.2.3"), True, "1.2.3")
    expect(satisfies("1.2.30", "1.2.3"), False, "1.2.30 vs 1.2.3")


@a.rule("star_matches_anything")
def _():
    for _ in range(300):
        expect(satisfies(vtext(rand_v(10**6)), "*"), True, "*")


@a.rule("caret_left_most_non_zero")
def _():
    for v, r, want in [("1.9.9", "^1.2.3", True), ("2.0.0", "^1.2.3", False), ("1.2.2", "^1.2.3", False),
                       ("0.2.9", "^0.2.3", True), ("0.3.0", "^0.2.3", False), ("0.0.3", "^0.0.3", True),
                       ("0.0.4", "^0.0.3", False), ("0.0.0", "^0.0.0", True), ("0.0.1", "^0.0.0", False),
                       ("0.10.0", "^0.9.0", False), ("1.10.0", "^1.9.0", True)]:
        expect(satisfies(v, r), want, (v, r))
    check_single(["^"], 4000)


@a.rule("tilde_next_minor")
def _():
    for v, r, want in [("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False), ("1.2.2", "~1.2.3", False),
                       ("0.0.9", "~0.0.3", True), ("0.1.0", "~0.0.3", False), ("1.10.0", "~1.9.0", False)]:
        expect(satisfies(v, r), want, (v, r))
    check_single(["~"], 3000)


@a.rule("all_comparators_must_hold")
def _():
    ops = [">=", ">", "<=", "<", "=", "", "*", "^", "~"]
    for _ in range(3000):
        comps = [rand_comp(ops) for _ in range(R.randint(1, 4))]
        anchor = next((c[1] for c in comps if c[1]), rand_v())
        v = near(anchor) if R.random() < 0.7 else rand_v()
        rng = " ".join(ctext(c) for c in comps)
        expect(satisfies(vtext(v), rng), all(holds(v, c) for c in comps), (vtext(v), rng))


BAD_VERSIONS = ["", "1", "1.2", "1.2.3.4", "a.b.c", "1.2.x", "-1.2.3", "1.-2.3", "1..3", ".1.2", "1.2.", "1.2.3-beta",
                "v1.2.3", "1.2.3.", "x", "1,2,3"]
BAD_RANGES = ["", ">=", "<", "=", "^", "~", ">=1.2", "^1", "~1.2", ">=1.2.3.4", ">>1.2.3", "=>1.2.3",
              "!1.2.3", "!=1.2.3", "abc", "**", "^*", "1.2", ">=1.0.0 <2.0", ">=1.0.0 x", "1.2.3 ^", "1.x", "1.2.*"]


@a.error("invalid_version_raises")
def _():
    for v in BAD_VERSIONS:
        for r in ("*", ">=0.0.0", "1.2.3"):
            raises(lambda: satisfies(v, r), ValueError, repr((v, r)))


@a.error("empty_or_malformed_range_raises")
def _():
    for r in BAD_RANGES:
        raises(lambda: satisfies("1.2.3", r), ValueError, repr(r))


@a.error("fuzzed_malformed_comparator_raises")
def _():
    junk = ["x", "-", "..", ".", "!", "?", "a", "^", "~", "*", ">", "<", "="]
    for _ in range(1500):
        good = [ctext(rand_comp([">=", ">", "<=", "<", "=", "", "^", "~"])) for _ in range(R.randint(1, 3))]
        # any position: a malformed range raises even after a comparator that already fails
        i = R.randrange(len(good))
        text = good[i]
        op_len = len(text) - len(text.lstrip("<>=^~"))
        body = text[op_len:]
        kind = R.randrange(3)
        if kind == 0:  # drop a version part
            body = ".".join(body.split(".")[:R.randint(1, 2)])
        elif kind == 1:  # extra part
            body = body + "." + str(R.randint(0, 9))
        else:  # junk inside the version
            ch = R.choice(junk)
            pos = R.randint(1 if ch in "<>=^~*" else 0, len(body))  # at 0 an operator char would make a valid operator
            body = body[:pos] + ch + body[pos:]
            parts = body.split(".")
            if len(parts) == 3 and all(p.isascii() and p.isdigit() for p in parts):
                continue
        good[i] = text[:op_len] + body
        raises(lambda: satisfies("1.2.3", " ".join(good)), ValueError, repr(" ".join(good)))


@a.robust("100000_checks_and_long_range")
def _():
    timed_call("from ranges import satisfies\nr = ' '.join(['>=0.0.0', '<1000.0.0', '^1.2.3', '~1.5.0', '*'] * 200)\n"
               "assert satisfies('1.5.7', r) and not satisfies('1.6.0', r)\n"
               "assert sum(satisfies(f'1.{i % 20}.{i % 7}', '^1.2.0 <1.10.0') for i in range(100000)) > 0", timeout=10)


a.finish()
