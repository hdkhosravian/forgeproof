"""sql_where: evaluate a SQL WHERE-clause expression against one row.

    evaluate(expr: str, row: dict) -> bool | None

Returns True, False, or None (SQL UNKNOWN).  `expr` must be a `str` and
`row` a `dict`; anything else raises TypeError.  The whole expression is
tokenised and parsed BEFORE anything is evaluated, so a syntax error is
always ValueError even if evaluation would have failed earlier.

Errors (exactly these):
  * ValueError -- any lexical or syntax error (1, 2), and the two LIKE
    pattern errors of 3f.
  * KeyError   -- a column that is not a key of `row`.
  * TypeError  -- the type errors of 3 (and bad argument types above).
Evaluation is depth-first, left to right, with NO short-circuiting: every
sub-expression is always evaluated (so "FALSE AND missing = 1" raises
KeyError and "TRUE OR 1 = 'a'" raises TypeError), and the first error met
in that order is the one raised.

1. Tokens
---------
Between tokens only ASCII whitespace (space, \\t, \\n, \\r, \\f, \\v) is
allowed; any other character that does not start a token is ValueError.
  * string literal: '...' ; a doubled '' inside stands for one '.  Any
    other character (newlines, double quotes, backslashes) is literal.
    'it''s' is the string it's ; '' is the empty string.  Unterminated ->
    ValueError.
  * number literal: optional sign "+" or "-" immediately followed by
    ASCII digits with an optional fraction: [+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)
    ("7", "007", "-2", "1.", ".5", "+0.50").  There is no exponent and no
    arithmetic: a number immediately followed by one of [A-Za-z0-9_.]
    is ValueError ("1e3", "1.2.3", "12abc", "1..2"), and a
    sign that is not immediately followed by such a number is ValueError
    ("- 5", "-x", "--").  Only ASCII 0-9 are digits.  Every number literal
    denotes its EXACT decimal value, of any length (never a float:
    0.1 is exactly one tenth).
  * identifier: [A-Za-z_][A-Za-z0-9_]* (ASCII).  If it equals, ignoring
    ASCII case, one of the keywords AND OR NOT IS NULL IN BETWEEN LIKE
    ESCAPE TRUE FALSE, it is that keyword; otherwise it is a column
    reference whose name is the identifier converted to ASCII LOWERCASE
    (so `Price` and `PRICE` both look up row["price"]).
  * quoted identifier: "..." ; a doubled "" stands for one ".  It is a
    column reference with exactly that name (case kept, never a keyword:
    "Price", "and", "a b" are columns).  Empty ("") or unterminated ->
    ValueError.
  * operators and punctuation: = <> != < <= > >= ( ) ,
    ("==", "=<", "!", "[" ... are ValueError.)

2. Grammar (lowest to highest precedence)
----------------------------------------
    expr      := and_expr ( OR and_expr )*
    and_expr  := not_expr ( AND not_expr )*
    not_expr  := NOT not_expr | predicate
    predicate := "(" expr ")"
               | operand [ cmp_op operand
                         | IS [NOT] NULL
                         | [NOT] IN "(" operand ( "," operand )* ")"
                         | [NOT] BETWEEN operand AND operand
                         | [NOT] LIKE operand [ ESCAPE operand ] ]
    operand   := number | string | NULL | TRUE | FALSE | column
    cmp_op    := = | <> | != | < | <= | > | >=
The whole input must be one expr (nothing may follow it; empty input is
ValueError).  Consequences:
  * NOT binds looser than a predicate: "NOT a = 1" is NOT (a = 1); AND
    binds tighter than OR.
  * a predicate has at most one suffix: "a = 1 = TRUE", "a IS NULL IS
    NULL", "a < b < c" are ValueError.
  * parentheses only group boolean expressions; a parenthesised group is
    never an operand: "(a) = 1" and "a IN ()" are ValueError, as is a
    trailing comma in an IN list.
  * the AND right after BETWEEN's lower bound belongs to BETWEEN:
    "x BETWEEN 1 AND 2 AND y" is (x BETWEEN 1 AND 2) AND y.
  * "x NOT NULL", "x IS 1", "x NOT = 1" are ValueError.

3. Values and evaluation
------------------------
An operand evaluates to NULL (None), a boolean, a number or a string.
Literals: NULL -> None, TRUE/FALSE -> True/False, numbers/strings as in 1.
A column evaluates to row[name] (KeyError if absent), which must be None,
a bool, an int, a decimal.Decimal that is finite, or a str.  Anything else
(including float, NaN/Infinity Decimals, bytes, lists) is TypeError when
the column is evaluated.  bool is NOT a number here even though Python's
bool is an int subclass.  Three categories: boolean, number (int and
Decimal, compared by exact value, so 1 = 1.0 is true), string.

  a. bare operand as a predicate (no suffix): its value must be a boolean
     (result: that value) or NULL (result: None); a number or string is
     TypeError.  "flag", "TRUE", "NULL" are valid expressions.
  b. comparison "x op y": if x or y is NULL the result is None (no type
     check is made).  Otherwise both must be in the same category, else
     TypeError.  Numbers and strings support all six operators; strings
     compare by Unicode code point, case-sensitively, trailing spaces
     significant ('a' < 'a ' < 'b', 'B' < 'a').  Booleans support only =,
     <> and != ; <, <=, >, >= on two booleans is TypeError.
  c. "x IS NULL" is True iff x is NULL, else False; IS NOT NULL is its
     negation.  Never None, and no type error beyond the column-value rule
     above (a float column is still TypeError).
  d. "x IN (v1, ..., vn)" is exactly  (x = v1) OR ... OR (x = vn)  with
     every comparison evaluated (type errors included, even after a TRUE
     item): TRUE if any is TRUE, else None if any is None, else FALSE.  So
     NULL IN (1, 2) is None, 1 IN (2, NULL) is None, 1 IN (1, NULL) is
     True, and 1 IN (1, 'a') is TypeError.  "x NOT IN (...)" is
     NOT (x IN (...)), so 1 NOT IN (2, NULL) is None.
  e. "x BETWEEN a AND b" is exactly  (x >= a) AND (x <= b)  (both
     evaluated; a > b simply gives FALSE; NULL bounds can still give
     FALSE: 5 BETWEEN NULL AND 3 is False).  NOT BETWEEN is its NOT.
  f. "x LIKE p [ESCAPE e]": operands are evaluated (x, p, then e); if any
     is NULL the result is None.  Otherwise all must be strings, else
     TypeError; e must be exactly one character, else ValueError.  The
     pattern matches the WHOLE of x, case-sensitively: "%" matches any
     sequence of characters (including none and including newlines), "_"
     exactly one character, every other character itself (regex
     metacharacters and backslash are ordinary).  With ESCAPE, the escape
     character followed by "%", "_" or the escape character itself
     matches that character literally; the escape character followed by
     anything else or at the end of the pattern is ValueError (checked
     for the whole pattern, regardless of x).  Without ESCAPE there is no
     escape character.  NOT LIKE is its NOT.
     Matching must take at most O(len(x) * len(p)) time (patterns such as
     '%a%a%a%a%a%a%a%a%a%a%b' against long strings of "a" must be fast).
  g. Logic is Kleene three-valued: NOT None is None; AND is False if any
     side is False, else None if any is None, else True; OR is True if any
     side is True, else None if any is None, else False.  Operands of
     NOT/AND/OR are predicates, so they are always True/False/None.

Examples (row = {"a": 1, "s": "x", "n": None, "flag": True}):
    "a = 1" -> True        "a = NULL" -> None      "n IS NULL" -> True
    "NOT n = 1" -> None    "n = 1 OR a = 1" -> True "n = 1 AND a = 2" -> False
    "a IN (2, NULL)" -> None    "a NOT IN (2, NULL)" -> None
    "a BETWEEN 0 AND 1" -> True "s LIKE '_'" -> True "flag AND a > 0" -> True
    "a = 'x'" -> TypeError      "a = TRUE" -> TypeError    "flag" -> True
    "A = 1" -> True (looks up "a")   "\\"A\\" = 1" -> KeyError
    "a = 1 AND" -> ValueError        "a = 1e0" -> ValueError
"""


def evaluate(expr: str, row: dict) -> bool | None:
    raise NotImplementedError
