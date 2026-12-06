"""Audit for satisfies (semver_range.py). Oracle: a second implementation written from the docstring in a different
shape (hand-written scanner, floor/ceiling formulation of the expansion table, explicit precedence comparison)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from semver_range import satisfies  # noqa: E402

a = Audit()
R = a.rng
DIGITS = "0123456789"
IDCHARS = set(DIGITS + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-")
WILD = ("x", "X", "*")


# ---------------------------------------------------------------- oracle
def num_ok(t):
    return t != "" and all(c in DIGITS for c in t) and not (len(t) > 1 and t[0] == "0")


def idents(t, numeric_rule):
    if t is None:
        return None
    ids = t.split(".")
    for i in ids:
        if i == "" or any(c not in IDCHARS for c in i):
            raise ValueError(t)
        if numeric_rule and all(c in DIGITS for c in i) and not num_ok(i):
            raise ValueError(t)
    return ids


def split_tail(text):
    main, plus, build = text.partition("+")
    if plus:
        idents(build, False)
    core, dash, pre = main.partition("-")
    return core, (idents(pre, True) if dash else None), bool(plus)


def o_version(text):
    core, pre, _ = split_tail(text)
    parts = core.split(".")
    if len(parts) != 3 or not all(num_ok(p) for p in parts):
        raise ValueError(text)
    return [int(p) for p in parts], pre


def o_partial(text):
    """Returns (given numeric parts as a list of length 0-3, prerelease identifiers or None)."""
    core, pre, has_build = split_tail(text)
    parts = core.split(".")
    if len(parts) > 3:
        raise ValueError(text)
    nums, wild = [], False
    for p in parts:
        if p in WILD:
            wild = True
        elif num_ok(p) and not wild:
            nums.append(int(p))
        else:
            raise ValueError(text)
    if (pre is not None or has_build) and len(nums) < 3:
        raise ValueError(text)
    return nums, pre


def cmp_ids(x, y):
    for i, j in zip(x, y):
        xi, yj = i.isdigit(), j.isdigit()
        if xi and yj:
            c = (int(i) > int(j)) - (int(i) < int(j))
        elif xi != yj:
            c = -1 if xi else 1
        else:
            c = (i > j) - (i < j)
        if c:
            return c
    return (len(x) > len(y)) - (len(x) < len(y))


def cmp(v, w):
    (a_nums, a_pre), (b_nums, b_pre) = v, w
    for i, j in zip(a_nums, b_nums):
        if i != j:
            return -1 if i < j else 1
    if a_pre is None or b_pre is None:
        return (a_pre is None) - (b_pre is None)
    return cmp_ids(a_pre, b_pre)


def floor(nums, pre=None):
    return (nums + [0, 0, 0])[:3], pre


def bump(nums, at, pre):
    out = list(nums[:at + 1]) + [0, 0, 0]
    out[at] += 1
    return out[:3], pre


ZERO = ["0"]
NOTHING = [("<", ([0, 0, 0], ZERO))]
EVERY = [(">=", ([0, 0, 0], None))]


def o_term(tok):
    op = next((o for o in ("<=", ">=", "<", ">", "=", "^", "~") if tok.startswith(o)), "")
    nums, pre = o_partial(tok[len(op):])
    full, n = len(nums) == 3, len(nums)
    if n == 0:
        return NOTHING if op in ("<", ">") else EVERY
    if op in ("", "="):
        return [("=", (nums, pre))] if full else [(">=", floor(nums)), ("<", bump(nums, n - 1, ZERO))]
    if op == ">":
        return [(">", (nums, pre))] if full else [(">=", bump(nums, n - 1, None))]
    if op == ">=":
        return [(">=", floor(nums, pre))]
    if op == "<":
        return [("<", (nums, pre))] if full else [("<", floor(nums, ZERO))]
    if op == "<=":
        return [("<=", (nums, pre))] if full else [("<", bump(nums, n - 1, ZERO))]
    if op == "~":
        return [(">=", floor(nums, pre)), ("<", bump(nums, min(1, n - 1), ZERO))]
    at = next((i for i, x in enumerate(nums) if x), n - 1)
    return [(">=", floor(nums, pre)), ("<", bump(nums, at, ZERO))]


def o_hyphen(lo, hi):
    nums, pre = o_partial(lo)
    out = [(">=", floor(nums, pre))] if nums else list(EVERY)
    nums, pre = o_partial(hi)
    if len(nums) == 3:
        out.append(("<=", (nums, pre)))
    elif nums:
        out.append(("<", bump(nums, len(nums) - 1, ZERO)))
    return out


def o_range(text):
    sets = []
    for chunk in text.split("||"):
        toks = chunk.replace("\t", " ").split(" ")
        toks = [t for t in toks if t != ""]
        if not toks:
            raise ValueError(text)
        if "-" in toks:
            if len(toks) != 3 or toks[1] != "-":
                raise ValueError(text)
            sets.append(o_hyphen(toks[0], toks[2]))
        else:
            sets.append([c for t in toks for c in o_term(t)])
    return sets


TEST = {"<": lambda c: c < 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0, ">=": lambda c: c >= 0, "=": lambda c: c == 0}


def oracle(version, text):
    v = o_version(version)
    sets = o_range(text)
    for comps in sets:
        if not all(TEST[op](cmp(v, w)) for op, w in comps):
            continue
        if v[1] is None or any(w[1] is not None and w[0] == v[0] for _, w in comps):
            return True
    return False


def valid(fn, *args):
    try:
        fn(*args)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- generators
PRE_POOL = ["0", "1", "2", "11", "alpha", "beta", "a", "B", "rc", "x-1", "0a", "-"]


def g_pre():
    return ".".join(R.choice(PRE_POOL) for _ in range(R.randint(1, 3)))


def g_version(big=False):
    n = (lambda: R.randint(0, 10 ** R.randint(1, 40))) if big else (lambda: R.randint(0, 3))
    v = f"{n()}.{n()}.{n()}"
    if R.random() < 0.4:
        v += "-" + g_pre()
    if R.random() < 0.2:
        v += "+" + R.choice(["b", "001", "x.y-z", "exp.sha.5114f85"])
    return v


def g_partial(allow_tail=True):
    k = R.choice([0, 1, 2, 3, 3, 3])
    parts = [str(R.randint(0, 3)) for _ in range(k)]
    if k < 3 and R.random() < 0.5:
        parts += [R.choice(WILD)] * R.randint(1, 3 - k)
    if not parts:
        parts = [R.choice(WILD)]
    text = ".".join(parts)
    if allow_tail and k == 3:
        if R.random() < 0.35:
            text += "-" + g_pre()
        if R.random() < 0.1:
            text += "+b.1"
    return text


def g_term(ops=("", "=", "<", "<=", ">", ">=", "^", "~")):
    return R.choice(ops) + g_partial()


def sep():
    return "".join(R.choice(" \t ") for _ in range(R.randint(1, 3)))


def g_set(ops=("", "=", "<", "<=", ">", ">=", "^", "~"), hyphen=0.15):
    if R.random() < hyphen:
        return g_partial() + sep() + "-" + sep() + g_partial()
    return sep().join(g_term(ops) for _ in range(R.randint(1, 3)))


def g_range(**kw):
    return "||".join(R.choice(["", " ", "\t"]) + g_set(**kw) + R.choice(["", " "]) for _ in range(R.randint(1, 3)))


def diff(pairs):
    for version, text in pairs:
        expect(satisfies(version, text), oracle(version, text), (version, text))


def near(_=None):
    """A version near the numbers mentioned in a range, so random checks land on both sides of bounds."""
    return g_version() if R.random() < 0.5 else f"{R.randint(0, 4)}.{R.randint(0, 4)}.{R.randint(0, 4)}" + (
        "-" + g_pre() if R.random() < 0.5 else "")


# ---------------------------------------------------------------- rules
@a.rule("docstring_examples")
def _():
    for v, r, want in [
            ("1.2.3-beta", ">=1.2.3-alpha", True), ("1.2.4-beta", ">=1.2.3-alpha", False), ("1.2.3-beta", ">1.0.0", False),
            ("1.0.0-beta", "*", False), ("1.2.3-beta", ">1.0.0 <=1.2.3-rc", True), ("1.2.3-beta", ">1.0.0 || >=1.2.3-a", True),
            ("1.2.3-beta", "^1.2.3-alpha", True), ("2.0.0-alpha", "^1.2.3", False), ("1.2.3", "1.2.3", True),
            ("1.2.3+build.5", "=1.2.3+x", True), ("0.2.5", "^0.2.3", True), ("0.3.0", "^0.2.3", False), ("0.0.4", "^0.0.3", False),
            ("1.3.0", "~1.2.3", False), ("2.3.9", "1.2.3 - 2.3", True), ("2.4.0", "1.2.3 - 2.3", False), ("1.0.0", "<1", False),
            ("1.9.9", "<=1", True), ("1.0.0", ">1", False), ("3.0.0", "1.x || >=2.5.0 <3", False), ("1.2.3", "1.2.3-2.0.0", False)]:
        expect(satisfies(v, r), want, (v, r))


@a.rule("precedence_chain")
def _():
    chain = ["1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-11", "1.0.0--", "1.0.0-0a", "1.0.0-B", "1.0.0-a", "1.0.0-alpha",
             "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc", "1.0.0-rc.1",
             "1.0.0-rc1"]
    for i, lo in enumerate(chain):
        for hi in chain[i + 1:]:
            expect(satisfies(lo, "<" + hi), True, (lo, "<", hi))
            expect(satisfies(hi, "<" + lo), False, (hi, "<", lo))
            expect(satisfies(lo, "<=" + lo), True, (lo, "<=", lo))
        expect(satisfies(lo, ">=1.0.0-0 <1.0.0"), True, lo)


@a.rule("precedence_random")
def _():
    for _ in range(3000):
        tup = f"{R.randint(0, 2)}.{R.randint(0, 2)}.{R.randint(0, 2)}"
        x = tup + ("-" + g_pre() if R.random() < 0.8 else "")
        y = tup + "-" + g_pre()
        for op in ("<", "<=", ">", ">=", "="):
            diff([(x, op + y)])
        diff([(g_version(), R.choice(["<", "<=", ">", ">=", "="]) + g_version())])


@a.rule("build_ignored")
def _():
    for _ in range(500):
        core = g_version().split("+")[0]
        expect(satisfies(core + "+b.1", "=" + core + "+zz"), True, core)
        expect(satisfies(core + "+0001", core), True, core)
        expect(satisfies(core + "+b", ">" + core + "+a"), False, core)


@a.rule("big_numbers")
def _():
    for _ in range(800):
        v = g_version(big=True)
        w = g_version(big=True).split("+")[0]
        diff([(v, R.choice(["<", "<=", ">", ">=", "=", "^", "~"]) + w)])
    diff([("1.0.0-alpha.99999999999999999999", ">1.0.0-alpha.9999999999999999999")])


@a.rule("primitive_comparators")
def _():
    diff((near(""), R.choice(["<", "<=", ">", ">=", "=", ""]) + g_partial()) for _ in range(3000))


@a.rule("x_ranges")
def _():
    for t in ["*", "x", "X", "1.x", "1.X.x", "1.2.*", "0.x", "x.x.x", "2", "2.0"]:
        for _ in range(40):
            diff([(near(""), t)])
    diff((near(""), g_partial()) for _ in range(2000))


@a.rule("partial_and_star_comparators")
def _():
    for t in [">*", "<*", "<=*", ">=*", ">x.x", "<X", ">1", "<1", "<=1", ">=1", ">1.2", "<1.2", "<=1.2", ">=1.2"]:
        for _ in range(40):
            diff([(near(""), t)])


@a.rule("caret")
def _():
    for t in ["^0", "^0.0", "^0.0.0", "^0.0.3", "^0.2", "^0.2.3", "^1", "^1.2", "^1.2.3", "^1.2.3-beta", "^0.0.3-rc", "^*"]:
        for _ in range(60):
            diff([(near(""), t)])
    diff((near(""), "^" + g_partial()) for _ in range(2000))


@a.rule("tilde")
def _():
    for t in ["~0", "~0.0", "~1", "~1.2", "~1.2.3", "~0.2.3-beta", "~x"]:
        for _ in range(60):
            diff([(near(""), t)])
    diff((near(""), "~" + g_partial()) for _ in range(2000))


@a.rule("hyphen_ranges")
def _():
    for t in ["1.2.3 - 2.3.4", "1.2.3 - 2.3", "1.2 - 2", "* - 2", "1 - *", "1.2.3-alpha - 2.0.0-rc", "0 - 0"]:
        for _ in range(60):
            diff([(near(""), t)])
    diff((near(""), g_set(hyphen=1.0)) for _ in range(2000))


@a.rule("and_or_whitespace")
def _():
    diff((near(""), g_range()) for _ in range(4000))


@a.rule("prerelease_rule")
def _():
    for _ in range(4000):
        tup = f"{R.randint(0, 2)}.{R.randint(0, 2)}.{R.randint(0, 2)}"
        diff([(tup + "-" + g_pre(), g_range())])


@a.rule("minus_zero_upper_bounds")
def _():
    for v, r in [("2.0.0-beta", "1.x >=2.0.0-alpha"), ("1.3.0-0", "~1.2.3 >=1.3.0-0"), ("2.0.0-0", "<=1 >=2.0.0-0"),
                 ("1.0.0-a", "<1 >=1.0.0-0"), ("0.1.0-a", "^0.0 >=0.0.0-0 || ^0.0.1 >0.1.0-0")]:
        expect(satisfies(v, r), False, (v, r))
    expect(satisfies("1.0.0-a", "<1.0.0 >=1.0.0-0"), True, "explicit prerelease comparator allows")


# ---------------------------------------------------------------- errors
BAD_VERSIONS = ["", "1.2", "1.2.3.4", "v1.2.3", "=1.2.3", " 1.2.3", "1.2.3 ", "01.2.3", "1.02.3", "1.2.03", "1.2.3-",
                "1.2.3-01", "1.2.3-a..b", "1.2.3+", "1.2.3+a..b", "1.2.3-a_b", "1.2.x", "١.2.3", "1.２.3", "1.2.3\n",
                "1.2.3-é", "-1.2.3", "1..3", "1.2.3+a+b", "1.2.3-.a", "1.2.3-a.", "1.2.3+a.", "*"]
BAD_RANGES = ["", "   ", "1.2.3 ||", "|| 1.2.3", "1.2.3 |||| 2.0.0", "1 | 2", "|", ">= 1.2.3", ">=", "==1.2.3", "=>1",
              "~>1.2", "v1.2.3", "1.x.3", "*.2", "1.2-beta", "1.2.x-beta", "1.2+b", "1.2.3 -", "- 1.2.3", "1 - 2 - 3",
              "1 - 2 3", ">1 - 2", "1 - <2", "1.2.3\n", "1.2.3 <2", "01.2.3", "<>1", "^^1", "~=1", "1.2.3-01",
              "１.2.3", "1.2.3 ,2", "x.1", "1.2.3.4", "1.2.3+"]


@a.error("invalid_versions_listed")
def _():
    for v in BAD_VERSIONS:
        raises(lambda: satisfies(v, "*"), ValueError, repr(v))


@a.error("invalid_ranges_listed")
def _():
    for r in BAD_RANGES:
        raises(lambda: satisfies("1.2.3", r), ValueError, repr(r))


JUNK = [" ", "\t", "\n", ".", "-", "+", "|", "||", "x", "*", "0", "01", "_", "v", "=", "<", ">", "^", "~", "١", " ", ",", ".."]


def mutate(text):
    pos = R.randint(0, len(text))
    if R.random() < 0.3 and text:
        return text[:pos] + text[pos + 1:]
    return text[:pos] + R.choice(JUNK) + text[pos:]


@a.error("fuzzed_invalid_versions")
def _():
    hits = 0
    for _ in range(3000):
        bad = mutate(g_version())
        if not valid(o_version, bad):
            hits += 1
            raises(lambda: satisfies(bad, "*"), ValueError, repr(bad))
    assert hits > 500, hits


@a.error("fuzzed_invalid_ranges")
def _():
    hits = 0
    for _ in range(3000):
        bad = mutate(g_range())
        if not valid(o_range, bad):
            hits += 1
            raises(lambda: satisfies("1.2.3", bad), ValueError, repr(bad))
    assert hits > 500, hits


@a.error("validated_before_matching")
def _():
    raises(lambda: satisfies("1.2.3", "1.2.3 || bad"), ValueError, "later invalid set")
    raises(lambda: satisfies("1.2.3", "* || 1.x.3"), ValueError, "later invalid set")
    raises(lambda: satisfies("1.2.3", ">=1.0.0 =>1"), ValueError, "invalid AND term after a match")


@a.error("type_errors")
def _():
    for v, r in [(None, "*"), ("1.2.3", None), (b"1.2.3", "*"), ("1.2.3", b"*"), (123, "*"), ("1.2.3", ["*"])]:
        raises(lambda: satisfies(v, r), TypeError, repr((v, r)))


# ---------------------------------------------------------------- robust
@a.robust("huge_numbers")
def _():
    timed_call("from semver_range import satisfies\nn = '9' * 30000\n"
               "assert satisfies(f'{n}.{n}.{n}', f'^{n}.{n}.{n}')\nassert not satisfies(f'{n}.0.0', f'<{n}')", timeout=10)


@a.robust("many_sets_and_terms")
def _():
    timed_call("from semver_range import satisfies\n"
               "r = ' || '.join(f'>={i}.0.0 <{i}.5.0' for i in range(1, 4000))\nassert not satisfies('0.1.0', r)\n"
               "assert satisfies('3999.4.0', r)\n"
               "r = ' '.join(f'>={i}.0.0-0' for i in range(5000))\nassert not satisfies('5.0.0', r)", timeout=10)


@a.robust("long_identifiers")
def _():
    timed_call("from semver_range import satisfies\npre = '.'.join(['alpha', '1'] * 20000)\n"
               "assert satisfies('1.0.0-' + pre, '>=1.0.0-' + pre[:-2])\n"
               "for bad in ['1.2.3-' + '0' * 50000 + '!', '1.2.3-' + '0.' * 25000 + '01', '1.2.3-' + 'a' * 60000 + '..',"
               " '1.2.3+' + 'a.' * 30000]:\n"
               "    try:\n        satisfies(bad, '*')\n    except ValueError:\n        pass\n"
               "    else:\n        raise SystemExit('accepted ' + bad[:20])\n"
               "try:\n    satisfies('1.2.3', '1.2.3-' + '0' * 50000 + ' x')\nexcept ValueError:\n    pass\n"
               "else:\n    raise SystemExit('accepted')", timeout=10)


a.finish()
