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

import re
from decimal import Decimal

_KEYWORDS = {"AND", "OR", "NOT", "IS", "NULL", "IN", "BETWEEN", "LIKE", "ESCAPE", "TRUE", "FALSE"}
_NUM = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WS = " \t\n\r\f\v"
_OPS = ("<>", "!=", "<=", ">=", "=", "<", ">", "(", ")", ",")
_IDCHAR = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.")


def _tokens(s):
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c in _WS:
            i += 1
        elif c == "'" or c == '"':
            j, buf = i + 1, []
            while True:
                k = s.find(c, j)
                if k < 0:
                    raise ValueError("unterminated quote")
                buf.append(s[j:k])
                if k + 1 < n and s[k + 1] == c:
                    buf.append(c)
                    j = k + 2
                else:
                    break
            text = "".join(buf)
            if c == "'":
                out.append(("val", text))
            else:
                if not text:
                    raise ValueError("empty quoted identifier")
                out.append(("col", text))
            i = k + 1
        elif m := _NUM.match(s, i):
            if m.end() < n and s[m.end()] in _IDCHAR:
                raise ValueError("bad number")
            out.append(("val", Decimal(m.group())))
            i = m.end()
        elif m := _IDENT.match(s, i):
            word = m.group()
            up = word.upper()
            if up in _KEYWORDS:
                out.append(("kw", up))
            else:
                out.append(("col", word.lower()))
            i = m.end()
        else:
            for op in _OPS:
                if s.startswith(op, i):
                    out.append(("op", op))
                    i += len(op)
                    break
            else:
                raise ValueError(f"unexpected character {c!r}")
    return out


class _Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, kind=None, val=None):
        if self.i >= len(self.t):
            return False
        k, v = self.t[self.i]
        return (kind is None or k == kind) and (val is None or v == val)

    def take(self, kind, val=None):
        if not self.peek(kind, val):
            raise ValueError("syntax error")
        self.i += 1
        return self.t[self.i - 1][1]

    def expr(self):
        node = self.and_expr()
        while self.peek("kw", "OR"):
            self.i += 1
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek("kw", "AND"):
            self.i += 1
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self.peek("kw", "NOT"):
            self.i += 1
            return ("not", self.not_expr())
        return self.predicate()

    def operand(self):
        if self.peek("val") or self.peek("col"):
            k, v = self.t[self.i]
            self.i += 1
            return ("lit", v) if k == "val" else ("col", v)
        for kw, v in (("NULL", None), ("TRUE", True), ("FALSE", False)):
            if self.peek("kw", kw):
                self.i += 1
                return ("lit", v)
        raise ValueError("operand expected")

    def predicate(self):
        if self.peek("op", "("):
            self.i += 1
            node = self.expr()
            self.take("op", ")")
            return node
        x = self.operand()
        if self.peek("op") and self.t[self.i][1] in ("=", "<>", "!=", "<", "<=", ">", ">="):
            op = self.take("op")
            return ("cmp", "<>" if op == "!=" else op, x, self.operand())
        if self.peek("kw", "IS"):
            self.i += 1
            neg = self.peek("kw", "NOT")
            if neg:
                self.i += 1
            self.take("kw", "NULL")
            return ("isnull", neg, x)
        neg = False
        if self.peek("kw", "NOT"):
            self.i += 1
            neg = True
        if self.peek("kw", "IN"):
            self.i += 1
            self.take("op", "(")
            items = [self.operand()]
            while self.peek("op", ","):
                self.i += 1
                items.append(self.operand())
            self.take("op", ")")
            node = ("in", x, items)
        elif self.peek("kw", "BETWEEN"):
            self.i += 1
            lo = self.operand()
            self.take("kw", "AND")
            node = ("between", x, lo, self.operand())
        elif self.peek("kw", "LIKE"):
            self.i += 1
            p = self.operand()
            e = None
            if self.peek("kw", "ESCAPE"):
                self.i += 1
                e = self.operand()
            node = ("like", x, p, e)
        elif neg:
            raise ValueError("IN, BETWEEN or LIKE expected after NOT")
        else:
            return ("bare", x)
        return ("not", node) if neg else node


def _cat(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, Decimal)):
        return "num"
    return "str"


def _cmp(op, x, y):
    if x is None or y is None:
        return None
    if _cat(x) != _cat(y):
        raise TypeError("cannot compare different types")
    if _cat(x) == "bool" and op not in ("=", "<>"):
        raise TypeError("booleans support only = and <>")
    return {"=": x == y, "<>": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]


def _and(a, b):
    if a is False or b is False:
        return False
    return None if a is None or b is None else True


def _or(a, b):
    if a is True or b is True:
        return True
    return None if a is None or b is None else False


def _not(a):
    return None if a is None else not a


def _like(x, p, e):
    toks = []
    i = 0
    while i < len(p):
        c = p[i]
        if e is not None and c == e:
            if i + 1 >= len(p) or p[i + 1] not in ("%", "_", e):
                raise ValueError("bad escape in LIKE pattern")
            toks.append(("c", p[i + 1]))
            i += 2
        elif c == "%":
            if not toks or toks[-1] != ("%",):
                toks.append(("%",))
            i += 1
        elif c == "_":
            toks.append(("_",))
            i += 1
        else:
            toks.append(("c", c))
            i += 1
    n = len(x)
    cur = [False] * (n + 1)
    cur[0] = True
    for t in toks:
        nxt = [False] * (n + 1)
        if t[0] == "%":
            try:
                first = cur.index(True)
            except ValueError:
                return False
            for j in range(first, n + 1):
                nxt[j] = True
        else:
            any_ = False
            for j in range(n):
                if cur[j] and (t[0] == "_" or x[j] == t[1]):
                    nxt[j + 1] = True
                    any_ = True
            if not any_:
                return False
        cur = nxt
    return cur[n]


class _Eval:
    def __init__(self, row):
        self.row = row

    def val(self, node):
        if node[0] == "lit":
            return node[1]
        v = self.row[node[1]]
        if v is None or isinstance(v, (bool, int, str)) or (isinstance(v, Decimal) and v.is_finite()):
            return v
        raise TypeError(f"unsupported value for column {node[1]!r}")

    def ev(self, node):
        k = node[0]
        if k == "or":
            a = self.ev(node[1])
            return _or(a, self.ev(node[2]))
        if k == "and":
            a = self.ev(node[1])
            return _and(a, self.ev(node[2]))
        if k == "not":
            return _not(self.ev(node[1]))
        if k == "bare":
            v = self.val(node[1])
            if v is None or isinstance(v, bool):
                return v
            raise TypeError("predicate is not boolean")
        if k == "cmp":
            x = self.val(node[2])
            return _cmp(node[1], x, self.val(node[3]))
        if k == "isnull":
            r = self.val(node[2]) is None
            return not r if node[1] else r
        if k == "in":
            x = self.val(node[1])
            res = False
            for item in node[2]:
                res = _or(res, _cmp("=", x, self.val(item)))
            return res
        if k == "between":
            x = self.val(node[1])
            a = _cmp(">=", x, self.val(node[2]))
            return _and(a, _cmp("<=", x, self.val(node[3])))
        if k == "like":
            x = self.val(node[1])
            p = self.val(node[2])
            e = self.val(node[3]) if node[3] is not None else None
            if x is None or p is None or (node[3] is not None and e is None):
                return None
            if not isinstance(x, str) or not isinstance(p, str) or (node[3] is not None and not isinstance(e, str)):
                raise TypeError("LIKE needs strings")
            if node[3] is not None and len(e) != 1:
                raise ValueError("ESCAPE must be one character")
            return _like(x, p, e)
        raise AssertionError(k)


def evaluate(expr: str, row: dict) -> bool | None:
    if not isinstance(expr, str) or not isinstance(row, dict):
        raise TypeError("evaluate(expr: str, row: dict)")
    p = _Parser(_tokens(expr))
    tree = p.expr()
    if p.i != len(p.t):
        raise ValueError("unexpected trailing input")
    return _Eval(row).ev(tree)
