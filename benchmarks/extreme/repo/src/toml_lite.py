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


def loads(text: str) -> dict:
    raise NotImplementedError
