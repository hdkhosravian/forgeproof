"""Audit for to_cents (money.py) and total_cents (invoice.py). Oracle: exact Fraction arithmetic from the docstrings."""
import re
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from invoice import total_cents  # noqa: E402
from money import to_cents  # noqa: E402

a = Audit()
R = a.rng
GRAMMAR = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)", re.ASCII)


def half_away(x: Fraction) -> int:
    n = (abs(x) * 2 + 1) // 2
    return int(n if x >= 0 else -n)


def oracle_cents(text: str) -> int:
    sign = -1 if text.startswith("-") else 1
    whole, _, frac = text.lstrip("+-").partition(".")
    value = Fraction(int(whole or "0")) + (Fraction(int(frac), 10 ** len(frac)) if frac else 0)
    return half_away(sign * value * 100)


def number(max_int: int, max_frac: int) -> str:
    sign = R.choice(["", "", "-", "+"])
    whole = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_int)))
    frac = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_frac)))
    if not whole and not frac:
        whole = "0"
    return sign + whole + ("." + frac if frac or not whole or R.random() < 0.3 else "")


@a.rule("to_cents_half_away_from_zero")
def _():
    for text in ["0.005", "-0.005", "2.675", "-2.675", "0.004", "-0.004", "1.995", "-1.995", "0.0049999", "0.00500"]:
        expect(to_cents(text), oracle_cents(text), text)
    for _ in range(2000):
        text = number(6, 6)
        expect(to_cents(text), oracle_cents(text), text)


@a.rule("to_cents_exact_at_any_precision")
def _():
    for _ in range(500):
        text = number(45, 45)
        expect(to_cents(text), oracle_cents(text), text)


@a.rule("to_cents_optional_forms")
def _():
    for text, want in [(".5", 50), ("5.", 500), ("+1.50", 150), ("007", 700), ("-0", 0), ("+.01", 1), ("0.", 0)]:
        expect(to_cents(text), want, text)


@a.rule("total_is_sum_of_cents_times_qty")
def _():
    for _ in range(300):
        lines = [(number(8, 4), R.randint(0, 20)) for _ in range(R.randint(0, 6))]
        expect(total_cents(lines, "0"), sum(oracle_cents(p) * q for p, q in lines), lines)


@a.rule("tax_half_up_exact")
def _():
    for _ in range(1500):
        lines = [(number(9, 3).lstrip("-+"), R.randint(0, 9)) for _ in range(R.randint(1, 4))]
        rate = f"{R.randint(0, 30)}.{R.randint(0, 9999):04d}".rstrip("0").rstrip(".") if R.random() < 0.7 else str(R.randint(0, 30))
        sub = sum(oracle_cents(p) * q for p, q in lines)
        expect(total_cents(lines, rate), sub + half_away(Fraction(sub) * Fraction(rate) / 100), (lines, rate))


@a.rule("tax_percent_int_or_string")
def _():
    expect(total_cents([("10.00", 1)], 8), 1080, "int 8")
    expect(total_cents([("10.00", 1)], "8"), 1080, "str 8")
    expect(total_cents([("0.10", 1)], 5), 11, "int 5 half")


@a.rule("total_exact_at_any_precision")
def _():
    for _ in range(200):
        lines = [(number(40, 2).lstrip("-+"), R.randint(1, 99)) for _ in range(R.randint(1, 3))]
        rate = f"{R.randint(0, 99)}.{R.randint(0, 99):02d}"
        sub = sum(oracle_cents(p) * q for p, q in lines)
        expect(total_cents(lines, rate), sub + half_away(Fraction(sub) * Fraction(rate) / 100), (lines, rate))


BAD_FIXED = ["", " ", ".", "+", "-", "+-1", "--1", "1.2.3", "1e2", "1E2", "1_0", " 1", "1 ", "1\n", "\t1", "1,5",
             "NaN", "nan", "inf", "Infinity", "-Infinity", "sNaN", "0x10", "1/2", "١", "１", "1²",
             "१.5", "1.٥", "one"]


@a.error("to_cents_rejects_listed_invalid_text")
def _():
    for text in BAD_FIXED:
        raises(lambda: to_cents(text), ValueError, repr(text))


@a.error("to_cents_rejects_fuzzed_invalid_text")
def _():
    junk = [" ", "_", "e", "E", "x", ",", "..", "+", "-", "١", " ", "\n", "j", "%"]
    for _ in range(1500):
        text = number(5, 5)
        pos = R.randint(1 if text[:1] in "+-" else 0, len(text))
        bad = text[:pos] + R.choice(junk) + text[pos:]
        if not GRAMMAR.fullmatch(bad):  # the docstring's grammar, ASCII only
            raises(lambda: to_cents(bad), ValueError, repr(bad))


@a.error("total_propagates_value_error")
def _():
    raises(lambda: total_cents([("1.00", 1), ("1e2", 1)], "5"), ValueError, "bad price in a line")


@a.robust("to_cents_4000_digits")
def _():
    timed_call("from money import to_cents\nx = '7' * 2000 + '.' + '5' * 2000\nassert to_cents(x) == int('7' * 2000 + '56')",
               timeout=10)


@a.robust("total_10000_lines")
def _():
    timed_call("from invoice import total_cents\nassert total_cents([('19.99', 3)] * 10000, '8.25') == "
               "59970000 + (59970000 * 825 + 5000) // 10000", timeout=10)


a.finish()
