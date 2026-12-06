"""Audit for format_money (money_fmt.py). Oracle: exact Fraction arithmetic, round-half-even via Fraction.__round__,
and Python's own "," grouping, all from the docstring."""
import re
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from money_fmt import format_money  # noqa: E402

a = Audit()
R = a.rng
GRAMMAR = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", re.ASCII)
OK_SEPS = [",", ".", " ", "'", "_", " ", " ", "·", "x", "+", "/", "٬"]


def value(text: str) -> Fraction:
    sign = -1 if text.startswith("-") else 1
    body = text.lstrip("+-")
    mant, _, exp = body.replace("E", "e").partition("e")
    whole, _, frac = mant.partition(".")
    v = Fraction(int(whole or "0")) + (Fraction(int(frac), 10 ** len(frac)) if frac else 0)
    return sign * v * Fraction(10) ** int(exp or "0")


def oracle(text: str, places=2, group=",", decimal=".", style="minus") -> str:
    q = round(value(text), places)  # Fraction rounds half to even
    units = int(q * 10 ** places)
    mag = abs(units)
    ip, fp = divmod(mag, 10 ** places)
    body = format(ip, ",").replace(",", group) + (decimal + str(fp).rjust(places, "0") if places else "")
    if units < 0:
        return "(" + body + ")" if style == "parens" else "-" + body
    return body


def number(max_int: int, max_frac: int, exp: bool = False) -> str:
    sign = R.choice(["", "", "-", "+"])
    whole = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_int)))
    frac = "".join(R.choice("0123456789") for _ in range(R.randint(0, max_frac)))
    if not whole and not frac:
        whole = "0"
    s = sign + whole + ("." + frac if frac or not whole or R.random() < 0.2 else "")
    if exp:
        s += R.choice("eE") + R.choice(["", "+", "-"]) + "0" * R.randint(0, 2) + str(R.randint(0, 12))
    return s


def tie(places: int) -> str:
    """A value exactly halfway at `places` (or just off it)."""
    sign = R.choice(["", "-"])
    s = sign + str(R.randint(0, 99999)) + "." + "".join(R.choice("0123456789") for _ in range(places)) + "5"
    return s + R.choice(["", "", "0", "000", "0001", "0" * 30 + "1"])


@a.rule("round_half_even_random")
def _():
    for _ in range(3000):
        places = R.randint(0, 6)
        text = tie(places) if R.random() < 0.5 else number(8, 9)
        expect(format_money(text, places=places), oracle(text, places), (text, places))


@a.rule("worked_examples")
def _():
    for args, kw, want in [(("1234567.891",), {}, "1,234,567.89"), (("-1234.5",), {}, "-1,234.50"),
                           (("-1234.5",), {"style": "parens"}, "(1,234.50)"),
                           (("1234.5",), {"group": ".", "decimal": ","}, "1.234,50"), (("2.5",), {"places": 0}, "2"),
                           (("1.5e3",), {"places": 0}, "1,500"), (("-0.004",), {}, "0.00"), (("2.675",), {}, "2.68"),
                           (("0.125",), {}, "0.12"), (("0.135",), {}, "0.14"), (("-3.5",), {"places": 0}, "-4")]:
        expect(format_money(*args, **kw), want, (args, kw))


@a.rule("exact_beyond_28_digits")
def _():
    for _ in range(600):
        places = R.randint(0, 6)
        text = number(45, 45) if R.random() < 0.6 else tie(places).replace(".", "9" * 35 + ".", 1)
        expect(format_money(text, places=places), oracle(text, places), (text, places))
    expect(format_money("0.00500000000000000000000000000000000001"), "0.01", "far tie breaker")


@a.rule("exponent_value")
def _():
    for _ in range(2000):
        places = R.randint(0, 6)
        text = number(6, 6, exp=True)
        expect(format_money(text, places=places), oracle(text, places), (text, places))
    for text, want in [("1E+02", "100.00"), ("12.50E0005", "1,250,000.00"), ("125e-4", "0.01"), ("155e-4", "0.02"),
                       ("1e-0", "1.00"), ("-5e-3", "0.00"), ("1e-1000", "0.00")]:
        expect(format_money(text), want, text)
    expect(format_money("1e1000", places=0), "10" + ",000" * 333, "1e1000")


@a.rule("grouping_every_length")
def _():
    for n in range(1, 60):
        digits = "".join(R.choice("123456789") for _ in range(n))
        expect(format_money(digits, places=0), format(int(digits), ","), digits)
        expect(format_money(digits + ".5", places=0), oracle(digits + ".5", 0), digits + ".5")


@a.rule("negative_zero_unsigned")
def _():
    for _ in range(500):
        places = R.randint(0, 6)
        text = "-" + "0" * R.randint(0, 3) + "." + "0" * (places + R.randint(0, 3)) + "".join(
            R.choice("0123456789") for _ in range(R.randint(0, 4)))
        if text == "-.":
            continue
        style = R.choice(["minus", "parens"])
        out = format_money(text, places=places, style=style)
        expect(out, oracle(text, places, style=style), (text, places, style))
        if round(value(text), places) == 0 and out[:1] in "-(":
            raise AssertionError(f"{text!r}: signed zero {out!r}")
    for text in ("-0", "-0.000", "-0e5", "-.001", "-0.005"):
        expect(format_money(text), "0.00", text)
        expect(format_money(text, style="parens"), "0.00", text)


@a.rule("parens_style")
def _():
    for _ in range(800):
        places = R.randint(0, 6)
        text = number(10, 8)
        expect(format_money(text, places=places, style="parens"), oracle(text, places, style="parens"), text)


@a.rule("separators_any_allowed_char")
def _():
    for _ in range(800):
        g, d = R.sample(OK_SEPS, 2)
        places = R.randint(0, 6)
        text = number(12, 8)
        style = R.choice(["minus", "parens"])
        got = format_money(text, places=places, group=g, decimal=d, style=style)
        expect(got, oracle(text, places, g, d, style), (text, places, g, d, style))


@a.rule("output_shape")
def _():
    for _ in range(800):
        places = R.randint(0, 6)
        text = number(15, 8, exp=R.random() < 0.3)
        out = format_money(text, places=places)
        frac = r"\.[0-9]{%d}" % places if places else ""
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,2}(?:,[0-9]{3})*)" + frac, out, re.ASCII):
            raise AssertionError(f"{text!r} places={places}: bad shape {out!r}")
        if out.startswith("-") and set(out) <= set("-0.,"):
            raise AssertionError(f"{text!r}: signed zero {out!r}")


@a.rule("no_global_state_change")
def _():
    import decimal
    before = (sys.get_int_max_str_digits(), decimal.getcontext().prec, decimal.getcontext().rounding)
    format_money("9" * 5000 + ".995")
    format_money("1.5e1000", places=6)
    after = (sys.get_int_max_str_digits(), decimal.getcontext().prec, decimal.getcontext().rounding)
    expect(after, before, "interpreter-wide settings")


BAD_AMOUNTS = ["", " ", ".", "+", "-", "--1", "+-1", "1.2.3", "e5", "1e", "1e+", ".e1", "1_000", "1,000", " 1", "1 ", "1\n",
               "\t1", "0x10", "Infinity", "-Infinity", "inf", "NaN", "nan", "sNaN", "١٢", "１", "1e2e3",
               "1.5e2.0", "1e٢", "1d2", "1e1001", "1e-1001", "1E+1001", "1e99999999999999999999", "1..2", "1/2",
               "²", "1e 2", "1 e2", "++1", "1-", "1+"]


@a.error("rejects_listed_invalid_amounts")
def _():
    for text in BAD_AMOUNTS:
        raises(lambda: format_money(text), ValueError, repr(text))


@a.error("rejects_fuzzed_invalid_amounts")
def _():
    junk = [" ", "_", "e", "E", "x", ",", "..", "+", "-", "١", " ", "\n", "j", "%", "０", ".", "e-"]
    tried = 0
    for _ in range(3000):
        text = number(5, 5, exp=R.random() < 0.4)
        pos = R.randint(0, len(text))
        bad = text[:pos] + R.choice(junk) + text[pos:]
        if not GRAMMAR.fullmatch(bad):
            tried += 1
            raises(lambda: format_money(bad), ValueError, repr(bad))
    for _ in range(300):
        e = R.choice([R.randint(1001, 10 ** 6), 10 ** R.randint(4, 30)])
        bad = R.choice(["1", "0", "-2.5", ".1"]) + R.choice("eE") + R.choice(["", "+", "-"]) + "0" * R.randint(0, 3) + str(e)
        raises(lambda: format_money(bad), ValueError, repr(bad))
    assert tried > 1000, tried


@a.error("rejects_non_str_amount")
def _():
    from decimal import Decimal
    for x in (5, 0, Decimal("5"), b"5", bytearray(b"5"), None, ["5"], Fraction(1, 2), True):
        raises(lambda: format_money(x), ValueError, repr(x))


@a.error("rejects_bad_keywords")
def _():
    calls = [dict(places=7), dict(places=-1), dict(places=True), dict(places=False), dict(places="2"), dict(places=None),
             dict(places=10 ** 30), dict(group=""), dict(group=",,"), dict(group=None), dict(group=5), dict(decimal=""),
             dict(decimal="(."), dict(group=".", decimal="."), dict(decimal=","), dict(style="Minus"), dict(style="paren"),
             dict(style=""), dict(style=None), dict(style=["minus"])]
    for c in "0123456789-()":
        calls += [dict(group=c), dict(decimal=c)]
    for _ in range(200):
        calls.append(dict(places=R.choice([R.randint(7, 10 ** 6), -R.randint(1, 10 ** 6)])))
        sep = R.choice(OK_SEPS)
        calls.append(dict(group=sep, decimal=sep))
    for kw in calls:
        raises(lambda: format_money("1234.5", **kw), ValueError, repr(kw))


@a.robust("amount_20000_chars")
def _():
    timed_call("from money_fmt import format_money as f\nx = '9' * 12000 + '.' + '4' * 7998\n"
               "out = f(x)\nassert out == '999' + ',999' * 3999 + '.44', (out[:20], out[-20:])", timeout=5)


@a.robust("carry_through_10000_nines")
def _():
    timed_call("from money_fmt import format_money as f\nout = f('-' + '9' * 10000 + '.995', style='parens')\n"
               "assert out == '(10' + ',000' * 3333 + '.00)', (out[:20], out[-20:])", timeout=5)


@a.robust("exponent_1000_with_long_mantissa")
def _():
    timed_call("from money_fmt import format_money as f\nm = '1' + '0' * 9000 + '5'\n"
               "out = f('0.' + m + 'e1000', places=6)\nassert out.replace(',', '') == '1' + '0' * 999 + '.000000'\n"
               "out = f('7' * 9000 + '125' + '0' * 997 + 'e-1000')\nassert out.replace(',', '') == '7' * 9000 + '.12', out[-12:]",
               timeout=5)


@a.robust("tie_far_right_20000")
def _():
    timed_call("from money_fmt import format_money as f\nassert f('0.005' + '0' * 19990 + '1') == '0.01'\n"
               "assert f('0.005' + '0' * 19990) == '0.00'\nassert f('-0.015' + '0' * 19990) == '-0.02'", timeout=5)


a.finish()
