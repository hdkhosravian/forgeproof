"""Audit for add, sub, mul and cmp (bignum.py). Oracle: exact Fraction arithmetic and a canonical formatter written
from the docstring."""
import re
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from bignum import add, cmp, mul, sub  # noqa: E402

a = Audit()
R = a.rng
GRAMMAR = re.compile(r"[+-]?(?:[0-9]+|[0-9]+\.|\.[0-9]+|[0-9]+\.[0-9]+)", re.ASCII)
OPS = {"add": (add, lambda x, y: x + y), "sub": (sub, lambda x, y: x - y), "mul": (mul, lambda x, y: x * y)}


def value(text: str) -> Fraction:
    sign = -1 if text.startswith("-") else 1
    whole, _, frac = text.lstrip("+-").partition(".")
    return sign * (Fraction(int(whole or "0")) + (Fraction(int(frac), 10 ** len(frac)) if frac else 0))


def canon(v: Fraction) -> str:
    if v == 0:
        return "0"
    neg, v = v < 0, abs(v)
    scale = 0
    while (v * 10 ** scale).denominator != 1:
        scale += 1
    digits = str(int(v * 10 ** scale)).rjust(scale + 1, "0")
    ip, fp = (digits[:-scale], digits[-scale:]) if scale else (digits, "")
    return ("-" if neg else "") + ip + ("." + fp if fp else "")


def number(max_int: int, max_frac: int) -> str:
    sign = R.choice(["", "", "-", "+"])
    whole = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_int)))
    if R.random() < 0.2:
        whole = "0" * R.randint(1, 3) + whole
    frac = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_frac)))
    if R.random() < 0.2 and frac:
        frac += "0" * R.randint(1, 3)
    if not whole and not frac:
        whole = R.choice(["0", "7"])
    return sign + whole + ("." + frac if frac or (whole and R.random() < 0.15) or not whole else "")


def check_op(name, x, y):
    fn, op = OPS[name]
    expect(fn(x, y), canon(op(value(x), value(y))), f"{name}({x!r}, {y!r})")


@a.rule("documented_examples")
def _():
    for got, want in [(lambda: add("-0.5", "0.5"), "0"), (lambda: mul("-5", "0"), "0"), (lambda: add(".5", "0"), "0.5"),
                      (lambda: add("1.50", "0"), "1.5"), (lambda: add("2.5", "2.5"), "5"), (lambda: add("100", "0"), "100"),
                      (lambda: add("1000.000", "0"), "1000"), (lambda: add("10.0100", "0"), "10.01"),
                      (lambda: add("-123.450", "0"), "-123.45"), (lambda: add("+7", "-.5"), "6.5"),
                      (lambda: sub("1", "0.999"), "0.001"), (lambda: sub("0", "0.5"), "-0.5"),
                      (lambda: mul("12.5", "0.4"), "5"), (lambda: mul("-0.1", "0.1"), "-0.01"),
                      (lambda: add("0.9", "0.1"), "1"), (lambda: add("999.999", "0.001"), "1000"),
                      (lambda: mul("0.000001", "0.000001"), "0.000000000001"), (lambda: cmp("10", "9"), 1),
                      (lambda: cmp("-10", "-9"), -1), (lambda: cmp("1.0", "1"), 0), (lambda: cmp("-0", "0"), 0),
                      (lambda: cmp(".5", "0.50"), 0), (lambda: cmp("-1", "-0.5"), -1)]:
        expect(got(), want, "example")


@a.rule("add_exact_canonical")
def _():
    for _ in range(2000):
        check_op("add", number(12, 8), number(12, 8))


@a.rule("sub_exact_canonical")
def _():
    for _ in range(2000):
        check_op("sub", number(12, 8), number(12, 8))


@a.rule("mul_exact_canonical")
def _():
    for _ in range(1500):
        check_op("mul", number(10, 10), number(10, 10))
    for _ in range(100):
        check_op("mul", "0." + "0" * R.randint(0, 30) + str(R.randint(1, 999)), "-." + "0" * R.randint(0, 30) + "1")


@a.rule("zero_is_exactly_0")
def _():
    for _ in range(500):
        x = number(8, 6)
        y = ("-" + x.lstrip("+-")) if not x.startswith("-") else x[1:]
        expect(add(x, y), "0", f"add({x!r}, {y!r})")
        expect(sub(x, x.lstrip("+") + ("0" if "." in x else ".0")), "0", f"sub({x!r}, same value)")
        z = R.choice(["0", "-0", "+0", "-0.0", "0.000", ".0", "-.000", "00.", "-0."])
        expect(mul(z, x), "0", f"mul({z!r}, {x!r})")
        expect(mul(x, z), "0", f"mul({x!r}, {z!r})")
        expect(add(z, R.choice(["-0", "0.0", "+.0"])), "0", f"add({z!r}, zero)")


@a.rule("equivalent_operand_forms")
def _():
    for _ in range(400):
        body = "".join(R.choice("0123456789") for _ in range(R.randint(1, 6)))
        forms = [body, "0" * R.randint(1, 3) + body, "+" + body, body + ".", body + "." + "0" * R.randint(1, 3)]
        other = number(6, 6)
        for f in forms:
            expect(add(f, other), canon(value(body) + value(other)), f"add({f!r}, {other!r})")
            expect(mul(other, f), canon(value(body) * value(other)), f"mul({other!r}, {f!r})")
            expect(cmp(f, body), 0, f"cmp({f!r}, {body!r})")


@a.rule("cmp_by_value_plain_int")
def _():
    for _ in range(2500):
        x, y = number(6, 6), number(6, 6)
        if R.random() < 0.2:
            y = x + ("0" if "." in x else "")
        got = cmp(x, y)
        want = (value(x) > value(y)) - (value(x) < value(y))
        if type(got) is not int or got != want:
            raise AssertionError(f"cmp({x!r}, {y!r}): got {got!r}, want {want!r}")


@a.rule("several_hundred_digits_exact", timeout=60)
def _():
    for _ in range(30):
        x, y = number(400, 300), number(400, 300)
        for name in OPS:
            check_op(name, x, y)
        expect(cmp(x, y), (value(x) > value(y)) - (value(x) < value(y)), f"cmp big {x[:20]}..")


BAD = ["", "+", "-", ".", "+.", "-.", "1.2.3", "--1", "+-1", "-+1", "1e5", "1E5", " 1", "1 ", "1 2", "1_000", "0x10",
       "1,5", "NaN", "inf", "1-", "1+1", "1\n", "\n1", "١", "１", "1٢", "१.5", "1.٥", "\t1",
       "1\t", "+-", "..5", "5..", "1.-2", "²", "Infinity", "1/2", "-inf"]


@a.error("rejects_documented_invalid_operands")
def _():
    for bad in BAD:
        for name, fn in (("add", add), ("sub", sub), ("mul", mul), ("cmp", cmp)):
            raises(lambda: fn(bad, "1"), ValueError, f"{name}({bad!r}, '1')")
            raises(lambda: fn("1", bad), ValueError, f"{name}('1', {bad!r})")


@a.error("validates_both_operands_always")
def _():
    for good in ["0", "-0", "0.0", "1", "-5.5"]:
        for bad in ["1e5", "", "x", " 0"]:
            for fn in (add, sub, mul, cmp):
                raises(lambda: fn(good, bad), ValueError, f"{fn.__name__}({good!r}, {bad!r})")
                raises(lambda: fn(bad, good), ValueError, f"{fn.__name__}({bad!r}, {good!r})")


@a.error("rejects_fuzzed_invalid_operands")
def _():
    junk = [" ", "_", "e", "E", "x", ",", ".", "+", "-", "١", " ", "\n", "j", "%", "０"]
    fns = (add, sub, mul, cmp)
    for _ in range(2000):
        text = number(5, 5)
        pos = R.randint(0, len(text))
        bad = text[:pos] + R.choice(junk) + text[pos:]
        if GRAMMAR.fullmatch(bad):
            continue
        fn = R.choice(fns)
        other = number(4, 4)
        if R.random() < 0.5:
            raises(lambda: fn(bad, other), ValueError, f"{fn.__name__}({bad!r}, {other!r})")
        else:
            raises(lambda: fn(other, bad), ValueError, f"{fn.__name__}({other!r}, {bad!r})")


def _big_case(digits, frac):
    x = "-" + "".join(R.choice("123456789") for _ in range(digits)) + "." + "".join(R.choice("0123456789") for _ in range(frac))
    y = "".join(R.choice("123456789") for _ in range(digits)) + "." + "".join(R.choice("0123456789") for _ in range(frac))
    return x, y


@a.robust("mul_800_digits_under_10s")
def _():
    x, y = _big_case(500, 300)
    want = canon(value(x) * value(y))
    timed_call(f"from bignum import mul\nassert mul({x!r}, {y!r}) == {want!r}", timeout=10)


@a.robust("add_sub_cmp_800_digits_under_10s")
def _():
    x, y = _big_case(500, 300)
    s, d = canon(value(x) + value(y)), canon(value(x) - value(y))
    timed_call(f"from bignum import add, sub, cmp\nx, y = {x!r}, {y!r}\n"
               f"for _ in range(20):\n assert add(x, y) == {s!r} and sub(x, y) == {d!r} and cmp(x, y) == -1",
               timeout=10)


a.finish()
