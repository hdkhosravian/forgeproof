"""calc: a small arithmetic expression evaluator.

Public API
----------
    evaluate(text) -> int | float

The module must implement parsing and evaluation itself. The tests tokenize
the source file with Python's tokenize module and reject the file if, in code
(comments and docstrings are ignored), any identifier token is one of
`eval`, `exec`, `compile`, `ast` or `literal_eval`, wherever it appears
(builtin call, import, attribute such as `re.compile`, or keyword), or if any
string literal is exactly one of those five words. Do not use those names.

Characters and tokens
---------------------
* Whitespace is exactly space, tab (\\t), newline (\\n) and carriage return
  (\\r). It may appear between any two tokens, before the first token and after
  the last. It never appears inside a token: "1 2" is two numbers (an error),
  "7 / / 2" is two '/' tokens (an error), "1 . 5" is an error. Any other
  character that is not part of a token below (including other Unicode
  whitespace such as U+00A0) is an error.
* Number literals use only the ASCII digits 0-9. An integer literal is one or
  more digits ("0", "42", "007" which is 7). A decimal literal is digits, a dot,
  then digits ("1.5", "0.25", "00.50"); both sides of the dot are required, so
  ".5" and "5." are errors, as is "1.2.3". There is no exponent notation, no
  underscore, no hex ("1e3", "1_000", "0x10" are errors). Non-ASCII digits
  such as Arabic-Indic digits are errors.
  An integer literal is an int. A decimal literal is a float, converted exactly
  as Python's float() would ("0.1 + 0.2" gives 0.30000000000000004).
* Operators: + - * / // % ^ ; the longest match wins, so "//" written with the
  two slashes adjacent is floor division. There is no "**" operator.
* Parentheses ( ) group. Comma , is only legal as the separator between
  function arguments.
* Names are an ASCII letter or underscore followed by ASCII letters, digits or
  underscores, and are case sensitive. The only known names are the functions
  min, max and abs. A name must be immediately followed (ignoring whitespace)
  by "(" to be a call; "max (1, 2)" is a valid call. A name that is unknown, or
  a known name that is not called, is an error ("pi", "max", "MAX(1,2)",
  "sqrt(4)", "max2(1)"). There is no implicit multiplication: "2(3)",
  "(1)(2)", "2max(1)" are errors.

Grammar and precedence (highest binds tightest)
-----------------------------------------------
1. Atoms: number literal, parenthesised expression, function call.
2. ^  power, RIGHT associative: "2^3^2" is 2^(3^2) = 512.
3. Unary + and -, prefix, may be stacked ("--2" is 2, "-+-2" is 2, "- - 3" is 3).
   Unary minus binds LOWER than ^, so "-2^2" is -(2^2) = -4, while "(-2)^2" is 4.
   The right-hand operand of ^ may itself carry unary signs, and those signs
   apply to the whole power that follows them: "2^-1" is 0.5, and "2^-2^2" is
   2^(-(2^2)) = 0.0625. A unary sign may also follow any binary operator:
   "2*-3" is -6, "5--3" is 8, "5+-3" is 2.
4. * / // %  left associative, equal precedence: "8/2*3" is 12.0,
   "2*3%4" is 2, "7//2*2" is 6, "100//7//2" is 7.
5. + -  binary, left associative: "10-3-2" is 5.

A complete input must be exactly one expression; leftover tokens are an error
("1 2", "1)", "(1", "()", "1+", "*2", "^2", "2^", "+", "1 + * 2", "7/ /2").

Functions
---------
* min(a, b, ...) and max(a, b, ...) take one or more arguments, each of which
  is a full expression. They return the selected argument unchanged (type
  preserved): "min(1, 2.5)" is the int 1. If several arguments are equal the
  first of them is returned: "max(1, 1.0)" is the int 1, "min(1.0, 1)" is the
  float 1.0. "min()" and "max()" are arity errors; "max(1,)", "max(,1)" and
  "max(1 2)" are syntax errors; "max((1,2))" is an error.
* abs(x) takes exactly one argument; "abs()" and "abs(1, 2)" are errors. It
  keeps the type: abs(-3) is the int 3, abs(-2.5) is the float 2.5.
* A call is an atom, so "max(1,2)^2" is 4 and "-abs(-2)^2" is -4.

Arithmetic and result types
---------------------------
Values are Python ints (arbitrary precision) or Python floats (IEEE double);
bool and complex never appear in results.
* int op int stays an exact int for + - * // % and for ^ with a non-negative
  int exponent: "3^50" is the exact int 717897987691852588770249, "2^0" is 1,
  "0^0" is 1, "10^20+1" is 100000000000000000001.
* "/" always returns a float, even for ints: "6/3" is 2.0, "7/2" is 3.5.
* ^ with a negative int exponent returns a float: "2^-1" is 0.5,
  "(-2)^-1" is -0.5. Unary minus on the int 0 gives the int 0, so "2^-0" is the
  int 1.
* If either operand of an operator is a float, the result is a float ("2.0+1"
  is 3.0, "2^0.5" is the float square root of two, "2^3.0" is 8.0, "6//4.0"
  is 1.0).
* // is floor division and % is the matching remainder, with Python semantics:
  "-7//2" is -4, "7//-2" is -4, "-7%3" is 2, "7%-3" is -2, "7.5//2" is 3.0,
  "-5.5%2" is 0.5.
* Errors raised as ValueError (see below) also cover: "/", "//" or "%" with a
  zero divisor (int 0 or float 0.0, also when the zero comes from a
  sub-expression: "5/(2-2)", "0/0", "5%0.0"); "^" of zero (int or float) to a
  negative exponent ("0^-1", "0.0^-1"); "^" of a negative base to a
  non-integer exponent, whose result would not be a real number ("(-8)^0.5",
  "(-8)^(1/3)"), whereas an integer-valued exponent is fine ("(-8.0)^2.0" is
  64.0); any float result that is infinite or NaN, and any overflow, including
  an int too large to convert to float ("2.0^10000", "10.0^308*10",
  "10^400+0.5").

Errors
------
evaluate raises ValueError (never any other exception type, never returns
None) for: empty input or input that is only whitespace; any syntax error
described above; unknown names; wrong function arity; division or modulo by
zero; and the numeric failures listed under "Arithmetic and result types".
Valid inputs never raise. Nesting depth up to 50 parentheses must work.
"""


def evaluate(text):
    raise NotImplementedError
