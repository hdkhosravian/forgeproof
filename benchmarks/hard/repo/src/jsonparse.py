"""Strict JSON parser written from scratch.

Implement parse_json(text) below. It parses RFC 8259 JSON text held in a
Python str and returns the corresponding Python value.

Restrictions
------------
Importing the standard json module (or _json, simplejson, ujson, orjson),
ast or importlib is forbidden, and so is using the builtins eval, exec and
__import__. The parser must be hand written in this file. The source is
checked (by parsing it) for such imports and names.

Result types
------------
  JSON object  -> dict (keys are str)
  JSON array   -> list
  JSON string  -> str
  JSON true    -> True
  JSON false   -> False
  JSON null    -> None
  JSON number  -> int when the literal has neither a fraction nor an exponent
                  (arbitrary size, "-0" gives the int 0); float otherwise
                  ("1.0", "1e2", "2E-1", "-0.0" are floats and the float is
                  what Python's float() gives for the same text).
Any JSON value is valid at the top level, not only objects and arrays.
"7" -> 7, '"x"' -> "x", "null" -> None.

Errors
------
Every invalid input raises ValueError. No other exception type may escape,
for example not RecursionError, IndexError, TypeError or UnicodeError, and not
for very long or very deeply nested input either. This includes the empty
text "" and text containing only whitespace.

Whitespace
----------
Insignificant whitespace is allowed before and after any token and around the
whole text, and consists of exactly these four characters: space, tab ("\\t"),
line feed ("\\n") and carriage return ("\\r"). Any other character is not
whitespace, for example form feed, vertical tab, U+00A0, U+2003 and a leading
U+FEFF byte order mark are all errors where whitespace would be needed to be
skipped. Whitespace is not allowed inside a token ("tr ue", "- 1", "1 .5",
"1e 5" are errors).

Literals
--------
Exactly the lowercase words true, false and null. "True", "NULL", "nul" are
errors. NaN, Infinity and -Infinity are errors.

Numbers
-------
Grammar: an optional "-", then an integer part that is either a single "0" or
a digit 1-9 followed by any number of digits 0-9, then an optional fraction
(a "." followed by one or more digits), then an optional exponent (e or E,
an optional + or -, one or more digits). Only ASCII digits count as digits.
So "0", "-0", "10", "-12.5e+3", "0.5", "0e0", "1E-2" are valid, while
"01", "-01", "00", "+1", ".5", "1.", "-", "-.5", "1e", "1e+", "1.e2",
"0x1F", "1_000", "--1" and "1.5.2" are errors. Unicode digits such as
"٣" (Arabic-indic three) or fullwidth digits are errors.
A number is not allowed to run directly into other characters: "1x" and "12a"
are errors, and so are "1 2" (two values) and "[1 2]".

Strings
-------
A string starts and ends with a double quote. Characters in between are taken
literally, with these rules:
  * Any character may appear unescaped except the double quote, the backslash
    and the control characters U+0000 through U+001F. A raw control character
    (a real tab, newline, NUL, ...) inside a string is an error, in keys too.
    U+007F and non-ASCII characters (accented letters, U+2028, emoji) are
    allowed unescaped.
  * Escape sequences: \\" \\\\ \\/ \\b \\f \\n \\r \\t give the double quote,
    backslash, slash, backspace (U+0008), form feed (U+000C), line feed,
    carriage return and tab. "\\u" followed by exactly four hexadecimal digits
    (0-9, a-f, A-F in any mix of cases; only ASCII hex digits are allowed, so
    "\\u+041", "\\u0_41", "\\u 041" and fullwidth digits are errors) gives the
    character with that code point: "\\u00e9" -> "é", "\\u0000" -> NUL.
    Any other character after a backslash ("\\x", "\\a", "\\'", "\\U0041"), or a
    backslash or "\\u" escape cut short by the end of the text or by a quote
    ("\\u12", a string ending in a lone backslash), is an error.
  * Surrogates: a "\\u" escape for a high surrogate (D800-DBFF) must be
    immediately followed by a "\\u" escape for a low surrogate (DC00-DFFF);
    the pair together gives the single character of code point
    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00).
    "\\ud83d\\ude00" -> the one character U+1F600 (length 1).
    A high surrogate escape followed by anything else (another kind of
    escape such as "\\u0041", a literal character, the closing quote) is an
    error, and so is a low surrogate escape (DC00-DFFF) that is not directly
    preceded by a high surrogate escape. Reversed pairs are errors.
  * A string that is not closed before the end of the text is an error.

Arrays
------
"[" , zero or more comma separated values, "]". "[]", "[ ]", "[1, [2], {}]"
are valid. Trailing commas ("[1,]"), leading commas ("[,1]"), doubled commas,
a missing comma ("[1 2]") and an unclosed array are errors.

Objects
-------
"{" , zero or more comma separated "key : value" members, "}". Keys must be
strings (after escapes are decoded; two keys that differ only in escaping
are the same key, so {"a":1,"\\u0061":2} is {"a": 2}). Whitespace is allowed
around the colon and commas. Errors: unquoted or single quoted keys,
non-string keys, a missing colon, a missing value, trailing or leading commas,
and an unclosed object.
Duplicate keys: the LAST value wins, while the key keeps the position of its
first occurrence in the dict. '{"a":1,"b":2,"a":3}' -> {"a": 3, "b": 2} with
list(result) == ["a", "b"].

Nesting depth
-------------
Each array or object that is open at the same time adds one level; scalars add
none. A text with at most 200 nested levels is accepted, one with 201 is a
ValueError. "[" * 200 + "]" * 200 is valid, "[" * 201 + "]" * 201 is an error.
The same limit applies to objects ('{"a":' * 200 + "1" + "}" * 200 is valid
and the 201 version is an error) and to any mix of both. Only depth counts, not
the total number of containers: a flat array of 1000 empty arrays is fine.
Absurdly deep input such as "[" * 100000 (balanced or not) must also give a
ValueError, not RecursionError.

Trailing data
-------------
After the single top-level value only whitespace may follow. "1 2", "{} x",
"[]]", "null,", "true false", '"a""b"' and "1\\x00" are errors.
"""


def parse_json(text):
    raise NotImplementedError
