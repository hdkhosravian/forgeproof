"""toml_lite: parse a precisely specified subset of TOML 1.0.

    loads(text: str) -> dict

`text` must be a `str`; anything else raises TypeError.  Every other
problem with the input raises ValueError (a subclass is fine).  Nothing in
this module may print, and the input is never modified.

Result types: str, int, float, bool, datetime.datetime, datetime.date,
datetime.time, list (arrays and arrays of tables) and dict (tables).

Whitespace means space (U+0020) and tab only.  A newline is LF or CR LF; a
CR that is not immediately followed by LF is an error anywhere (also inside
strings and comments).  "Digit" always means ASCII 0-9 (never other Unicode
digits); "hex digit" means 0-9, a-f, A-F.

1. Document structure
---------------------
The document is a sequence of lines.  Each line is, after optional leading
whitespace, one of: empty, a comment, a key/value pair, a table header or an
array-of-tables header; the last three may be followed by whitespace and an
optional comment, then the newline (or the end of the text).  Anything else
after them on the same line ("a = 1 b = 2", "[t] x = 1") is an error.  The
empty text and a text of only blank lines/comments give {}.

Comments start with "#" (outside a string) and run to the end of the line.
A comment may contain any character except control characters: U+0000 to
U+0008, U+000A to U+001F and U+007F are errors (tab is allowed).

2. Keys
-------
A key is one or more key parts joined by "."; whitespace is allowed around
each "." ("a . b" is the key a.b).  A key part is:
  * bare: one or more of A-Z a-z 0-9 "_" "-" (ASCII only; "é" is an error);
    "1234", "true", "inf" are bare keys like any other, and "3.14" is the
    dotted key 3 -> 14;
  * a basic string "..." (escapes as in 4) or a literal string '...'.
    Quoted parts may be empty ("" = 1 gives key "").  Multi-line strings are
    never keys.
An empty bare part is an error ("a. = 1", ".a = 1", "= 1").  A bare part and
a quoted part with the same text are the same key (a and "a").

3. Key/value pairs
------------------
    key = value
The key, "=", and the value must be on the same line (whitespace around "="
is optional).  A value is required.  Dotted keys create and extend tables:
"a.b.c = 1" makes table a, inside it table b, inside it key c.

4. Strings
----------
Basic strings "...": any character except '"', '\\' and control characters
(as in 1; tab is allowed, a raw newline is an error).  Escapes:
    \\b \\t \\n \\f \\r \\" \\\\   and   \\uXXXX (exactly 4 hex digits)
    \\UXXXXXXXX (exactly 8 hex digits)
The \\u / \\U value must be a Unicode scalar value: U+D800..U+DFFF and values
above U+10FFFF are errors.  Every other escape is an error, including \\e,
\\xHH, \\a, \\', "\\ " and a backslash at the end of the line.

Literal strings '...': every character up to the next "'" taken as is (no
escapes; a backslash is an ordinary character); no newline; control
characters other than tab are errors.

Multi-line basic strings \"\"\"...\"\"\":
  * a newline immediately after the opening \"\"\" is dropped (only that one);
  * newlines are allowed and each newline (LF or CR LF) becomes "\\n";
  * line-ending backslash: a "\\" that is followed by only whitespace up to a
    newline is removed together with ALL whitespace and newlines that follow
    it, up to the next other character or the closing delimiter.  A "\\"
    followed by whitespace and then some other character on the same line is
    an invalid escape.  An escaped backslash "\\\\" at the end of a line is
    just a backslash; the newline after it is kept;
  * otherwise escapes and forbidden characters are as for basic strings;
  * one or two adjacent '"' may appear anywhere in the content, including
    right before the closing delimiter: the string ends at the first run of
    three or more '"'; a run of 3, 4 or 5 '"' closes the string and its first
    0, 1 or 2 quotes belong to the content ('\"\"\"a\"\"\""' is 'a"'); a run of 6
    or more is an error.  An escaped \\" never counts toward a run.
Multi-line literal strings '''...''': same newline, leading-newline and
quote-run rules with "'", but no escapes at all (a backslash is literal,
line-ending backslash is NOT special).

5. Integers
-----------
  * decimal: optional "+" or "-", then "0" or a digit 1-9 followed by digits;
    leading zeros are errors ("01", "+01", "-00"); "+0", "-0" are 0;
  * hexadecimal "0x", octal "0o", binary "0b" followed by at least one digit
    of that base; prefixes are lowercase only ("0X1" is an error); hex digits
    of either case; no sign allowed ("+0x1", "-0b1" are errors); leading zeros
    after the prefix are allowed ("0x00ff" is 255);
  * "_" is allowed only between two digits ("1_000", "0xdead_beef");
    "_1", "1_", "1__0", "0x_1" are errors;
  * the value must fit in a signed 64-bit integer, -2**63 .. 2**63-1, else
    error (also for hex/octal/binary: "0x8000000000000000" is an error).

6. Floats
---------
An integer part (decimal integer syntax as in 5: optional sign, no leading
zeros, "_" between digits), then a fractional part, an exponent, or both:
  * fractional part: "." followed by one or more digits ("1.", ".5", "1._5"
    are errors);
  * exponent: "e" or "E", optional "+"/"-", then one or more digits; leading
    zeros allowed here ("1e06");
  * "_" only between two digits, within each of the three parts ("1_0.0_1e1_0"
    is fine, "1_.0", "1._0", "1e_1", "1_e1" are errors).
Also "inf", "nan", each optionally signed ("+inf", "-inf", "+nan", "-nan");
lowercase only.  Floats are returned as Python float ("-0.0" keeps its sign).
A number written with digits whose value overflows to infinity ("1e400")
is an error; underflow to zero ("1e-400" -> 0.0) is fine.  An integer
literal never becomes a float ("1" is int 1, "1.0" and "1e0" are float).

7. Booleans: "true" and "false" (lowercase only).

8. Dates and times
------------------
    offset date-time  YYYY-MM-DDThh:mm:ss[.f]Z   or  ...[+-]hh:mm
    local date-time   YYYY-MM-DDThh:mm:ss[.f]
    local date        YYYY-MM-DD
    local time        hh:mm:ss[.f]
Fields have exactly that many digits.  The "T" may also be "t" or a single
space; "Z" may also be "z".  Seconds are required ("07:32" is an error).
The fraction has one or more digits; only the first 6 are used (microseconds,
padded with zeros on the right); further digits are dropped, NOT rounded
(".9999999" gives 999999 microseconds).  Ranges are those of the Python
datetime types (month 1-12, day valid for the month and year, hour 0-23,
minute and second 0-59; second 60 is an error).  An offset has hour 0-23
and minute 0-59.  Return types:
  * offset date-time: datetime.datetime with tzinfo
    datetime.timezone(timedelta(hours=±hh, minutes=±mm)); "Z" and "-00:00"
    give offset zero;
  * local date-time: naive datetime.datetime;  local date: datetime.date;
  * local time: datetime.time (naive).
"d = 1979-05-27 # c" is a date; "d = 1979-05-27 07:32:00" is a date-time;
"d = 1979-05-27 x" is an error.

9. Arrays
---------
"[" values separated by "," "]".  Values may be of mixed types.  Newlines,
whitespace and comments are allowed before and after every value and comma.
A single trailing comma after the last value is allowed ("[1, 2,]"); "[,]",
"[1,,2]" and a missing comma ("[1 2]") are errors.  "[]" is empty.

10. Inline tables
-----------------
"{" key = value pairs separated by "," "}", e.g. { x = 1, y.z = 2 }.
"{}" is empty.  No trailing comma ("{a = 1,}" is an error) and no newline
directly inside the braces (a newline is allowed only inside a value that
allows one, such as an array or a multi-line string).  Keys inside follow
the rules of 3 and 11 (dotted keys allowed, duplicates are errors).

11. Tables and the definition rules
-----------------------------------
"[key]" is a table header and "[[key]]" an array-of-tables header
(whitespace allowed inside the brackets around the key; the two "[" and the
two "]" of "[[" / "]]" must be adjacent; "[]" is an error).  Key/value pairs
after a header go into that table, those before any header into the root.

Every table is one of: IMPLICIT (created only as a parent by a header, e.g.
a by "[a.b]"), HEADER (defined by "[key]" or one element of "[[key]]"),
DOTTED (created by a dotted key), or INLINE (an inline table, any table
nested in one, and any table inside an array value).  Arrays written as values
are STATIC; arrays created by "[[key]]" are TABLE ARRAYS.

  a. A key may be assigned only once in a table ("a = 1" twice, or "a" and
     "\\"a\\"", is an error).
  b. "[k1....kn]": walk from the root.  For k1..k(n-1): a missing key creates
     an IMPLICIT table; an existing IMPLICIT, HEADER or DOTTED table is
     entered; an existing TABLE ARRAY enters its LAST element; anything else
     (non-table value, STATIC array, INLINE table) is an error.  For kn: a
     missing key creates a HEADER table; an existing IMPLICIT table becomes
     HEADER; anything else (HEADER, DOTTED, INLINE, any array, any value) is
     an error.  So "[a.b]" then "[a]" is fine, "[a]" twice is not, and
     "[a]\\nb.c = 1\\n[a.b]" is an error while "[a]\\nb.c = 1\\n[a.b.d]" is fine.
  c. "[[k1....kn]]": k1..k(n-1) as in b.  For kn: a missing key creates a
     TABLE ARRAY; an existing TABLE ARRAY is appended to; anything else
     (including a STATIC array such as "a = []", and any table) is an error.
     Each "[[...]]" appends a new empty HEADER table and makes it current.
  d. "k1....kn = v" in the current table: for k1..k(n-1) a missing key
     creates a DOTTED table; an existing DOTTED or IMPLICIT table is entered
     and becomes DOTTED; anything else (HEADER table, TABLE ARRAY, INLINE
     table, STATIC array, value) is an error.  Then kn must not exist yet.
     So "[a.b]\\nx = 1\\n[a]\\nb.y = 2" is an error, "[a.b.c]\\n[a]\\nb.d = 1"
     is fine, and after it "[a.b]" is an error (a.b became DOTTED).
  e. INLINE tables and STATIC arrays are complete: nothing can be added to
     them later by any header or dotted key ("a = {}\\n[a.b]",
     "a = {}\\na.b = 1", "a = []\\n[[a]]" are errors).

Examples:
    loads('a.b = 1\\n[c]\\nd = "x"') == {'a': {'b': 1}, 'c': {'d': 'x'}}
    loads('[[p]]\\nn = 1\\n[p.q]\\n[[p]]\\nn = 2') ==
        {'p': [{'n': 1, 'q': {}}, {'n': 2}]}
"""

import datetime as _dt
import math
import re

_BARE = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_NUMCH = set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_+-.")
_DEC = r"[+-]?(?:0|[1-9](?:_?[0-9])*)"
_INT = re.compile(_DEC)
_HEX = re.compile(r"0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*")
_OCT = re.compile(r"0o[0-7](?:_?[0-7])*")
_BIN = re.compile(r"0b[01](?:_?[01])*")
_FLOAT = re.compile(_DEC + r"(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?")
_SPECIAL = re.compile(r"[+-]?(?:inf|nan)")
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:([Tt ])([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?"
                   r"(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))?)?")
_TIME = re.compile(r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?")
_HEXD = re.compile(r"[0-9A-Fa-f]+")
_ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_LO, _HI = -2 ** 63, 2 ** 63 - 1


def _ctrl(c):
    return (c < " " and c != "\t") or c == "\x7f"


class _Parser:
    def __init__(self, s):
        self.s, self.i, self.n = s, 0, len(s)
        self.kind = {}  # id(dict) -> 'implicit' | 'header' | 'dotted'; unregistered dicts are frozen
        self.aot = set()  # ids of table arrays

    def err(self, msg="invalid TOML"):
        raise ValueError(f"{msg} at offset {self.i}")

    def peek(self):
        return self.s[self.i] if self.i < self.n else ""

    def ws(self):
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def comment(self):
        if self.peek() == "#":
            self.i += 1
            while self.i < self.n and self.s[self.i] != "\n":
                if _ctrl(self.s[self.i]):
                    self.err("control character in comment")
                self.i += 1

    def eol(self):
        self.ws()
        self.comment()
        if self.i < self.n:
            if self.s[self.i] != "\n":
                self.err("expected end of line")
            self.i += 1

    def parse(self):
        root = {}
        self.kind[id(root)] = "header"
        cur = root
        while True:
            self.ws()
            if self.i >= self.n:
                return root
            c = self.s[self.i]
            if c == "\n":
                self.i += 1
                continue
            if c == "#":
                self.comment()
                continue
            if c == "[":
                cur = self.header(root)
            else:
                self.keyval(cur, self.kind)
            self.eol()

    def header(self, root):
        aot = self.s.startswith("[[", self.i)
        self.i += 2 if aot else 1
        self.ws()
        keys = self.key()
        self.ws()
        if not self.s.startswith("]]" if aot else "]", self.i):
            self.err("expected ]")
        self.i += 2 if aot else 1
        t = root
        for k in keys[:-1]:
            if k not in t:
                t[k] = {}
                self.kind[id(t[k])] = "implicit"
                t = t[k]
                continue
            v = t[k]
            if isinstance(v, list) and id(v) in self.aot:
                t = v[-1]
            elif isinstance(v, dict) and id(v) in self.kind:
                t = v
            else:
                self.err("cannot extend")
        last = keys[-1]
        if aot:
            if last not in t:
                t[last] = []
                self.aot.add(id(t[last]))
            lst = t[last]
            if not (isinstance(lst, list) and id(lst) in self.aot):
                self.err("not a table array")
            new = {}
            self.kind[id(new)] = "header"
            lst.append(new)
            return new
        if last not in t:
            t[last] = {}
        elif not (isinstance(t[last], dict) and self.kind.get(id(t[last])) == "implicit"):
            self.err("table defined twice")
        self.kind[id(t[last])] = "header"
        return t[last]

    def key(self):
        keys = [self.keypart()]
        while True:
            self.ws()
            if self.peek() != ".":
                return keys
            self.i += 1
            self.ws()
            keys.append(self.keypart())

    def keypart(self):
        c = self.peek()
        if c == '"':
            return self.basic()
        if c == "'":
            return self.literal()
        j = self.i
        while self.i < self.n and self.s[self.i] in _BARE:
            self.i += 1
        if j == self.i:
            self.err("expected key")
        return self.s[j:self.i]

    def keyval(self, cur, kind):
        keys = self.key()
        self.ws()
        if self.peek() != "=":
            self.err("expected =")
        self.i += 1
        self.ws()
        val = self.value()
        t = cur
        for k in keys[:-1]:
            if k not in t:
                t[k] = {}
            elif not (isinstance(t[k], dict) and kind.get(id(t[k])) in ("dotted", "implicit")):
                self.err("cannot extend with dotted key")
            t = t[k]
            kind[id(t)] = "dotted"
        if keys[-1] in t:
            self.err("key defined twice")
        t[keys[-1]] = val

    def value(self):
        s, i = self.s, self.i
        c = self.peek()
        if c == '"':
            return self.mlbasic() if s.startswith('"""', i) else self.basic()
        if c == "'":
            return self.mlliteral() if s.startswith("'''", i) else self.literal()
        if c == "[":
            return self.array()
        if c == "{":
            return self.inline()
        if s.startswith("true", i):
            self.i += 4
            return True
        if s.startswith("false", i):
            self.i += 5
            return False
        m = _DATE.match(s, i)
        if m:
            self.i = m.end()
            return self.datetime(m)
        m = _TIME.match(s, i)
        if m:
            self.i = m.end()
            h, mi, se, fr = m.groups()
            return _dt.time(int(h), int(mi), int(se), self.micro(fr))
        j = i
        while self.i < self.n and s[self.i] in _NUMCH:
            self.i += 1
        tok = s[j:self.i]
        if _SPECIAL.fullmatch(tok):
            return float(tok)
        for rx, base in ((_HEX, 16), (_OCT, 8), (_BIN, 2), (_INT, 10)):
            if rx.fullmatch(tok):
                v = int(tok[2:] if base != 10 else tok, base)
                if not _LO <= v <= _HI:
                    self.err("integer out of range")
                return v
        if tok and _FLOAT.fullmatch(tok):
            v = float(tok.replace("_", ""))
            if math.isinf(v):
                self.err("float overflow")
            return v
        self.i = j
        self.err("invalid value")

    @staticmethod
    def micro(fr):
        return int(fr[:6].ljust(6, "0")) if fr else 0

    def datetime(self, m):
        y, mo, d, sep, h, mi, se, fr, z, sg, oh, om = m.groups()
        if sep is None:
            return _dt.date(int(y), int(mo), int(d))
        tz = None
        if z:
            tz = _dt.timezone.utc
        elif sg:
            if int(oh) > 23 or int(om) > 59:
                self.err("bad offset")
            off = _dt.timedelta(hours=int(oh), minutes=int(om))
            tz = _dt.timezone(-off if sg == "-" else off)
        return _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), self.micro(fr), tz)

    def escape(self):
        s = self.s
        self.i += 1
        c = self.peek()
        if c in _ESC:
            self.i += 1
            return _ESC[c]
        if c in ("u", "U"):
            k = 4 if c == "u" else 8
            h = s[self.i + 1:self.i + 1 + k]
            if len(h) != k or not _HEXD.fullmatch(h):
                self.err("bad unicode escape")
            v = int(h, 16)
            if 0xD800 <= v <= 0xDFFF or v > 0x10FFFF:
                self.err("not a scalar value")
            self.i += 1 + k
            return chr(v)
        self.err("invalid escape")

    def basic(self):
        self.i += 1
        out = []
        while True:
            c = self.peek()
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(self.escape())
            elif c == "" or _ctrl(c):
                self.err("bad character in string")
            else:
                out.append(c)
                self.i += 1

    def literal(self):
        self.i += 1
        j = self.i
        while self.peek() != "'":
            if self.peek() == "" or _ctrl(self.peek()):
                self.err("bad character in string")
            self.i += 1
        self.i += 1
        return self.s[j:self.i - 1]

    def _ml(self, q, escapes):
        s = self.s
        self.i += 3
        if self.peek() == "\n":
            self.i += 1
        out = []
        while True:
            c = self.peek()
            if c == q:
                j = self.i
                while self.peek() == q:
                    self.i += 1
                run = self.i - j
                if run < 3:
                    out.append(q * run)
                    continue
                if run > 5:
                    self.err("too many quotes")
                out.append(q * (run - 3))
                return "".join(out)
            if escapes and c == "\\":
                j = self.i + 1
                while j < self.n and s[j] in " \t":
                    j += 1
                if j < self.n and s[j] == "\n":
                    while j < self.n and s[j] in " \t\n":
                        j += 1
                    self.i = j
                else:
                    out.append(self.escape())
            elif c == "\n":
                out.append(c)
                self.i += 1
            elif c == "" or _ctrl(c):
                self.err("bad character in string")
            else:
                out.append(c)
                self.i += 1

    def mlbasic(self):
        return self._ml('"', True)

    def mlliteral(self):
        return self._ml("'", False)

    def skip_all(self):
        while True:
            self.ws()
            if self.peek() == "#":
                self.comment()
            elif self.peek() == "\n":
                self.i += 1
            else:
                return

    def array(self):
        self.i += 1
        out = []
        while True:
            self.skip_all()
            if self.peek() == "]":
                self.i += 1
                return out
            out.append(self.value())
            self.skip_all()
            c = self.peek()
            if c == ",":
                self.i += 1
            elif c == "]":
                self.i += 1
                return out
            else:
                self.err("expected , or ]")

    def inline(self):
        self.i += 1
        d, kind = {}, {}
        self.ws()
        if self.peek() == "}":
            self.i += 1
            return d
        while True:
            self.ws()
            self.keyval(d, kind)
            self.ws()
            c = self.peek()
            if c == "}":
                self.i += 1
                return d
            if c != ",":
                self.err("expected , or }")
            self.i += 1


def loads(text: str) -> dict:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    s = text.replace("\r\n", "\n")
    if "\r" in s:
        raise ValueError("bare carriage return")
    return _Parser(s).parse()
