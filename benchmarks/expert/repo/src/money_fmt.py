"""money_fmt: exact formatting of decimal amounts for display.

    format_money(amount: str, *, places: int = 2, group: str = ",",
                 decimal: str = ".", style: str = "minus") -> str

`amount` is a decimal number written as text.  The result is that number
rounded to `places` digits after the decimal point and written with
thousands grouping, e.g.

    format_money("1234567.891")                  -> "1,234,567.89"
    format_money("-1234.5")                      -> "-1,234.50"
    format_money("-1234.5", style="parens")      -> "(1,234.50)"
    format_money("1234.5", group=".", decimal=",") -> "1.234,50"
    format_money("2.5", places=0)                -> "2"
    format_money("1.5e3", places=0)              -> "1,500"
    format_money("-0.004")                       -> "0.00"

The computation is exact for every valid input, whatever its number of
digits: binary floating point must not be used anywhere (no `float`, no
float literals), and neither may any arithmetic with limited precision
(for example decimal.Decimal under its default 28-digit context).

Input grammar (ASCII only, nothing else is accepted)
----------------------------------------------------
    amount   = [sign] mantissa [exponent]
    sign     = "+" | "-"
    mantissa = digits ["." [digits]] | "." digits
    exponent = ("e" | "E") [sign] digits
    digits   = one or more of the ASCII characters 0-9

So "5", "+5", "-0", "007", "5.", ".5", "-.5", "1.25e2", "1E+02", "1e-3",
"12.50E0005" are valid, while "", " ", ".", "+", "-", "--1", "+-1", "1.2.3",
"e5", "1e", "1e+", ".e1", "1_000", "1,000", " 1", "1 ", "1\\n", "0x10",
"Infinity", "inf", "NaN", "١٢" (non-ASCII digits), "１" (fullwidth) are
invalid.  Leading zeros are allowed anywhere (mantissa and exponent).

The value is mantissa * 10 ** exponent.  The exponent's value (after
removing leading zeros; "e-0" is 0) must lie in -1000 to 1000 inclusive; outside
that range the input is invalid even though it is grammatical.

Rounding
--------
The value is rounded to the nearest multiple of 10 ** -places.  A value
exactly halfway between two multiples rounds to the one whose last kept
digit is even (round half to even, "banker's rounding"); the sign does not
matter for this (rounding is symmetric around zero):

    places=2:  "0.125" -> "0.12"   "0.135" -> "0.14"   "0.1250001" -> "0.13"
               "-0.125" -> "-0.12"  "2.675" -> "2.68"  "0.005" -> "0.00"
    places=0:  "0.5" -> "0"  "1.5" -> "2"  "2.5" -> "2"  "-3.5" -> "-4"

Halfway is decided on the exact value: every digit counts, however far to
the right ("0.00500000000000000000000000000000000001" -> "0.01").

Output
------
    [sign or "("] integer-part [decimal fraction-part] [")"]

* integer-part: the integer digits of the rounded magnitude with no leading
  zeros ("0" if the magnitude is below 1), split into groups of three
  digits from the right, joined by `group`: "1", "12", "123", "1,234",
  "12,345", "123,456", "1,234,567".  Every group is inserted, however long
  the number.
* fraction-part: exactly `places` digits (trailing zeros kept).  When
  places == 0 there is no fraction part and no `decimal` character.
* sign: if the ROUNDED value is negative, style "minus" puts "-" in front
  ("-1,234.50") and style "parens" wraps the whole number in parentheses
  ("(1,234.50)") with no "-".  If the rounded value is zero, the result has
  no sign and no parentheses, even when the input was negative ("-0",
  "-0.001" -> "0.00").  A positive value never gets "+".

Parameters
----------
* places: an int from 0 to 6 inclusive.  bool is not accepted (True/False are
  invalid), nor is any non-int (2.0, "2", None).
* group, decimal: each a str of exactly one character; the two must differ;
  neither may be an ASCII digit 0-9 or one of "-", "(", ")".  Any other
  character is allowed (" ", "'", "_", "\\u00a0", "\\u202f", ...).
* style: exactly "minus" or "parens" (case-sensitive).

Errors
------
format_money raises ValueError, and never any other exception, when
`amount` is not a str (int, Decimal, bytes, None, ...), does not follow the
grammar, or has an exponent outside -1000 to 1000, or when any keyword
argument breaks the rules above.

Size and side effects
---------------------
Inputs of up to 20_000 characters (with exponents up to 1000 in size) must
be formatted exactly, each within 1 second.  Note that the result can then
have more than 4300 digits, the default limit of Python's int <-> str
conversion; the function must work under the interpreter's default
settings and must not change any global state (such as
sys.set_int_max_str_digits or the decimal module's context).
"""


def format_money(amount, *, places=2, group=",", decimal=".", style="minus"):
    raise NotImplementedError
