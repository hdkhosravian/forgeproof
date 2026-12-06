"""Arbitrary-precision signed decimal-string arithmetic.

Public API: add(a, b), sub(a, b), mul(a, b), cmp(a, b).
All four take two str arguments. add, sub and mul return a str; cmp returns an int.

NUMBER SYNTAX (what counts as a valid operand)
  number := [sign] body
  sign   := "+" | "-"
  body   := digits | digits "." | "." digits | digits "." digits
  digits := one or more of the ASCII characters "0".."9"
  The body must contain at least one digit overall (before or after the point).
  Valid:   "0"  "-0"  "+7"  ".5"  "5."  "-.5"  "007"  "1.50"  "-123.450"  "0.000"
  Invalid: ""  "+"  "-"  "."  "+."  "-."  "1.2.3"  "--1"  "+-1"  "-+1"  "1e5"  "1E5"
           " 1"  "1 "  "1 2"  "1_000"  "0x10"  "1,5"  "NaN"  "inf"  "1-"  "1+1"
           "1\n"  "\n1"  and any string with a non-ASCII digit (e.g. Arabic-Indic or
           fullwidth digits). No whitespace is allowed anywhere, not even a trailing newline.
  Surrounding zeros are meaningful only as syntax: "007", "7.000", "+7" and "7." all denote
  the same value, 7. "-0", "-0.0" and "+0" all denote zero.

VALIDATION
  Every function validates BOTH operands, and raises ValueError if either is malformed,
  whatever the other operand is (for example mul("0", "1e5") raises ValueError even
  though zero times anything is zero).

OUTPUT FORMAT (canonical form) - add, sub and mul results must satisfy all of:
  * no leading "+" ;
  * a leading "-" only if the value is strictly negative; zero is always exactly "0",
    never "-0", "-0.0" or "0.0" (for example add("-0.5", "0.5") == "0", mul("-5", "0") == "0");
  * the integer part has no leading zeros, except that an integer part of zero is written
    as the single digit "0" (".5" + "0" gives "0.5", never ".5" or "00.5");
  * the fractional part has no trailing zeros; if the fractional part would be empty, the
    decimal point is omitted too, so integers have no point ("1.50" + "0" gives "1.5",
    "2.5" + "2.5" gives "5", never "5." or "5.0");
  * trailing zeros of the integer part are significant and are kept: add("100", "0") == "100",
    add("1000.000", "0") == "1000", add("10.0100", "0") == "10.01".
  Examples: add("-123.450", "0") == "-123.45"; add("+7", "-.5") == "6.5";
            sub("1", "0.999") == "0.001"; sub("0", "0.5") == "-0.5";
            mul("12.5", "0.4") == "5"; mul("-0.1", "0.1") == "-0.01";
            add("0.9", "0.1") == "1"; add("999.999", "0.001") == "1000".

OPERATIONS
  add(a, b): the exact value of a + b.
  sub(a, b): the exact value of a - b.
  mul(a, b): the exact value of a * b. It must be exact however many fractional digits the
             operands have (for example mul("0.000001", "0.000001") == "0.000000000001").
  cmp(a, b): -1 if a < b, 0 if a == b, 1 if a > b, comparing numeric VALUES, not text.
             cmp("10", "9") == 1, cmp("-10", "-9") == -1, cmp("1.0", "1") == 0,
             cmp("-0", "0") == 0, cmp(".5", "0.50") == 0, cmp("-1", "-0.5") == -1.
             The result must be the plain int -1, 0 or 1 (not a bool, not another number).
  Operands have no length limit (the tests use operands of several hundred digits, with
  and without fractional parts) and results must be exact. Each call on such operands
  must finish in a few seconds. Arguments are always str; behaviour for other types is
  unspecified.

IMPLEMENTATION RESTRICTIONS (enforced by scanning the source of this module)
  The arithmetic must be done digit by digit on the operand text. The code (outside
  docstrings and comments) must not use any of these: the built-in int or float
  constructors/names (this includes applying int to a single character), the Decimal class or
  the decimal module, the fractions module or Fraction, eval, exec, compile, __import__,
  importlib or the builtins module. Mentioning those words inside docstrings or comments
  is fine. Do not rebuild a Python integer out of an operand's digits by other means (for
  example by accumulating n * 10 + digit over the whole operand); work with digits.
"""


def add(a, b):
    raise NotImplementedError


def sub(a, b):
    raise NotImplementedError


def mul(a, b):
    raise NotImplementedError


def cmp(a, b):
    raise NotImplementedError
