"""Audit for evaluate (calc.py). Oracle: random expression trees rendered with minimal parentheses from the docstring's
grammar, each valued directly with Python int/float operators (the docstring's stated semantics)."""
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from calc import evaluate  # noqa: E402

a = Audit()
R = a.rng
ERR = object()
WS = " \t\n\r"
BIG = 2 ** 53


def typed(v):
    return (type(v).__name__, v)


def same(text, want):
    got = evaluate(text)
    if typed(got) != typed(want):
        raise AssertionError(f"{text!r}: got {got!r}, want {want!r}")


def apply(op, x, y):
    if x is ERR or y is ERR:
        return ERR
    if op in ("/", "//", "%") and y == 0:
        return ERR
    try:
        r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "/": lambda: x / y,
             "//": lambda: x // y, "%": lambda: x % y, "^": lambda: x ** y}[op]()
    except (ZeroDivisionError, OverflowError):
        return ERR
    if isinstance(r, complex) or (isinstance(r, float) and not math.isfinite(r)):
        return ERR
    return r


def leaf():
    if R.random() < 0.6:
        s = "0" * (R.random() < 0.15) + str(R.randint(0, 20))
        return [s], 4, int(s)
    s = "".join(R.choice("0123456789") for _ in range(R.randint(1, 2))) + "." + \
        "".join(R.choice("0123456789") for _ in range(R.randint(1, 3)))
    return [s], 4, float(s)


def wrap(node, need):
    return node[0] if node[1] >= need else ["("] + node[0] + [")"]


NEED = {"+": (0, 0, 1), "-": (0, 0, 1), "*": (1, 1, 2), "/": (1, 1, 2), "//": (1, 1, 2), "%": (1, 1, 2), "^": (3, 4, 2)}


def gen(d):
    """Return (tokens, precedence, value); precedence 4 atom, 3 power, 2 unary, 1 term, 0 expr."""
    if d == 0 or R.random() < 0.2:
        return leaf()
    k = R.random()
    if k < 0.12:
        sub, op = gen(d - 1), R.choice("+-")
        v = sub[2] if sub[2] is ERR or op == "+" else -sub[2]
        return [op] + wrap(sub, 2), 2, v
    if k < 0.24:
        name = R.choice(["min", "max", "abs"])
        args = [gen(d - 1) for _ in range(1 if name == "abs" else R.randint(1, 3))]
        toks = [name, "("]
        for i, arg in enumerate(args):
            toks += ([","] if i else []) + arg[0]
        vals = [arg[2] for arg in args]
        v = ERR if any(x is ERR for x in vals) else {"min": min, "max": max, "abs": lambda v: abs(v[0])}[name](vals)
        return toks + [")"], 4, v
    if k < 0.3:
        sub = gen(d - 1)
        return ["("] + sub[0] + [")"], 4, sub[2]
    x, y = gen(d - 1), gen(d - 1)
    op = R.choice(["+", "-", "*", "/", "//", "%", "^", "^"])
    vals_ok = x[2] is not ERR and y[2] is not ERR
    if op == "^" and not (vals_ok and abs(y[2]) <= 8 and abs(x[2]) <= 1000):
        op = "*"
    if op == "/" and vals_ok and isinstance(x[2], int) and isinstance(y[2], int) and max(abs(x[2]), abs(y[2])) > BIG:
        op = "-"  # int/int rounding above 2**53 is not specified
    prec, left, right = NEED[op]
    return wrap(x, left) + [op] + wrap(y, right), prec, apply(op, x[2], y[2])


def render(toks, spaced=False):
    out = toks[0]
    for t in toks[1:]:
        out += ("".join(R.choice(WS) for _ in range(R.randint(0, 2))) if spaced else "") + t
    return out


@a.rule("literals_int_and_decimal")
def _():
    for s in ["0", "42", "007", "00.50", "1.5", "0.25", "123456789012345678901234567890"]:
        same(s, int(s) if "." not in s else float(s))
    for _ in range(500):
        s = "".join(R.choice("0123456789") for _ in range(R.randint(1, 25)))
        same(s, int(s))
        d = s + "." + "".join(R.choice("0123456789") for _ in range(R.randint(1, 25)))
        same(d, float(d))
    same("0.1 + 0.2", 0.1 + 0.2)


@a.rule("precedence_associativity_random_trees", timeout=40)
def _():
    n = 0
    while n < 3000:
        toks, _, v = gen(R.randint(1, 4))
        if v is ERR:
            continue
        n += 1
        same(render(toks), v)


@a.rule("whitespace_between_any_tokens")
def _():
    n = 0
    while n < 1000:
        toks, _, v = gen(R.randint(1, 3))
        if v is ERR:
            continue
        n += 1
        same(R.choice(["", " ", "\t", "\n\r"]) + render(toks, spaced=True) + R.choice(["", " ", "\r\n"]), v)


@a.rule("power_right_assoc_and_unary_binding")
def _():
    for s, want in [("2^3^2", 512), ("-2^2", -4), ("(-2)^2", 4), ("--2", 2), ("-+-2", 2), ("- - 3", 3),
                    ("2^-1", 0.5), ("2^-2^2", 0.0625), ("2*-3", -6), ("5--3", 8), ("5+-3", 2),
                    ("-abs(-2)^2", -4), ("max(1,2)^2", 4), ("2^-0", 1), ("(-2)^-1", -0.5)]:
        same(s, want)


@a.rule("functions_min_max_abs")
def _():
    for s, want in [("min(1, 2.5)", 1), ("max(1, 1.0)", 1), ("min(1.0, 1)", 1.0), ("abs(-3)", 3), ("abs(-2.5)", 2.5),
                    ("max (1, 2)", 2), ("max(3)", 3), ("min(2, 1+1, 2.0)", 2), ("abs(0)", 0)]:
        same(s, want)
    for _ in range(500):
        vals = [R.choice([R.randint(-5, 5), float(R.randint(-5, 5)), R.randint(-5, 5) / 2]) for _ in range(R.randint(1, 5))]
        args = ", ".join(repr(v) if v >= 0 else f"-{-v!r}" for v in vals)
        same(f"min({args})", min(vals))
        same(f"max({args})", max(vals))
        same(f"abs({args.split(',')[0]})", abs(vals[0]))


@a.rule("result_types_and_exact_ints")
def _():
    for s, want in [("3^50", 3 ** 50), ("2^0", 1), ("0^0", 1), ("10^20+1", 10 ** 20 + 1), ("6/3", 2.0), ("7/2", 3.5),
                    ("2.0+1", 3.0), ("2^0.5", 2 ** 0.5), ("2^3.0", 8.0), ("6//4.0", 1.0), ("(-8.0)^2.0", 64.0),
                    ("-0", 0), ("8/2*3", 12.0), ("2*3%4", 2), ("7//2*2", 6), ("100//7//2", 7), ("10-3-2", 5)]:
        same(s, want)
    for _ in range(300):
        x, y = R.randint(-10 ** 30, 10 ** 30), R.randint(-10 ** 30, 10 ** 30)
        same(f"({x})*({y})+({x})", x * y + x)
        e = R.randint(0, 60)
        same(f"({x % 1000})^{e}", (x % 1000) ** e)


@a.rule("floor_div_and_mod_python_semantics")
def _():
    for s, want in [("-7//2", -4), ("7//-2", -4), ("-7%3", 2), ("7%-3", -2), ("7.5//2", 3.0), ("-5.5%2", 0.5)]:
        same(s, want)
    for _ in range(1000):
        x = R.choice([R.randint(-99, 99), R.randint(-999, 999) / 8])
        y = R.choice([R.randint(-20, 20), R.randint(-99, 99) / 4])
        if y == 0:
            continue
        sx = repr(x) if x >= 0 else f"(-{-x!r})"
        sy = repr(y) if y >= 0 else f"(-{-y!r})"
        same(f"{sx}//{sy}", x // y)
        same(f"{sx}%{sy}", x % y)


@a.rule("nesting_depth_50")
def _():
    same("(" * 50 + "1" + ")" * 50, 1)
    same("abs(" * 50 + "-2" + ")" * 50, 2)
    same("-(" * 50 + "3" + ")" * 50, 3)
    same("max(" * 50 + "1" + ", 2)" * 50, 2)


BAD_SYNTAX = ["", " ", "\t\n\r", "1 2", "7 / / 2", "1 . 5", "1 2", " 1", ".5", "5.", "1.2.3", "1e3", "1_000",
              "0x10", "١", "１", "1**2", "pi", "max", "MAX(1,2)", "sqrt(4)", "max2(1)", "2(3)", "(1)(2)",
              "2max(1)", "1)", "(1", "()", "1+", "*2", "^2", "2^", "+", "1 + * 2", "7/ /2", "min()", "max()",
              "max(1,)", "max(,1)", "max(1 2)", "max((1,2))", "abs()", "abs(1, 2)", "1,2", "(1,2)", "1==1", "1;2",
              "abs", "min (", "1+(2", "²", "1\x00", "_", "a(1)"]
BAD_NUMERIC = ["5/(2-2)", "0/0", "5%0.0", "5//0", "5/0.0", "0^-1", "0.0^-1", "(-8)^0.5", "(-8)^(1/3)", "2.0^10000",
               "10.0^308*10", "10^400+0.5", "10^400/1", "(10^400)*1.0", "1/(1-1)%2", "max(1, 1/0)"]


@a.error("rejects_documented_syntax_errors")
def _():
    for s in BAD_SYNTAX:
        raises(lambda: evaluate(s), ValueError, repr(s))


@a.error("rejects_documented_numeric_errors")
def _():
    for s in BAD_NUMERIC:
        raises(lambda: evaluate(s), ValueError, repr(s))


@a.error("random_trees_with_numeric_errors")
def _():
    n = 0
    while n < 800:
        toks, _, v = gen(R.randint(1, 4))
        if v is not ERR:
            continue
        n += 1
        text = render(toks)
        raises(lambda: evaluate(text), ValueError, repr(text))


@a.error("fuzz_illegal_character_inserted")
def _():
    junk = [" ", "&", "!", "=", "$", "e", "_", "'", '"', "#", "[", "٣", "１", ".", "x", " ", "**"]
    for _ in range(1500):
        toks, _, _v = gen(R.randint(1, 3))
        text = render(toks)
        pos = R.randint(0, len(text))
        j = R.choice(junk)
        if j == "." and (0 < pos < len(text) and text[pos - 1].isdigit() and text[pos].isdigit()):
            continue  # could form a valid decimal
        bad = text[:pos] + j + text[pos:]
        raises(lambda: evaluate(bad), ValueError, repr(bad))


@a.error("fuzz_unbalanced_parentheses")
def _():
    n = 0
    while n < 800:
        toks = gen(R.randint(1, 4))[0]
        idx = [i for i, t in enumerate(toks) if t in "()"]
        if not idx:
            continue
        n += 1
        del toks[R.choice(idx)]
        text = render(toks)
        raises(lambda: evaluate(text), ValueError, repr(text))


@a.error("fuzz_token_soup_only_value_error")
def _():
    alphabet = list("0123456789+-*/%(),. \t") + ["//", "min", "max", "abs", "1.5"]
    for _ in range(3000):
        text = "".join(R.choice(alphabet) for _ in range(R.randint(0, 12)))
        try:
            got = evaluate(text)
        except ValueError:
            continue
        except Exception as error:  # noqa: BLE001
            raise AssertionError(f"{text!r}: raised {type(error).__name__}: {error}")
        if type(got) not in (int, float) or (type(got) is float and not math.isfinite(got)):
            raise AssertionError(f"{text!r}: returned {got!r}")


@a.robust("nesting_50_mixed_fresh_process")
def _():
    timed_call("from calc import evaluate\n"
               "assert evaluate('(' * 50 + '1' + ')' * 50) == 1\n"
               "assert evaluate('max(' * 50 + '1' + ', 2)' * 50) == 2\n"
               "assert evaluate('-(' * 50 + '-2^2' + ')' * 50) == -4\n", timeout=10)


a.finish()
