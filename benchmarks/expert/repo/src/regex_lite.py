r"""regex_lite: a small regular-expression engine with guaranteed linear-time matching.

    match(pattern: str, text: str) -> tuple[str | None, ...] | None

Searches `text` for the LEFTMOST match of `pattern` (like `re.search`, not
`re.fullmatch`).  Returns None when there is no match.  Otherwise returns a
tuple whose first element is the whole matched substring, followed by one
element per capturing group in order of their opening parenthesis: the
group's captured substring, or None if the group did not participate in the
match.  The tuple always has 1 + (number of groups) elements.

    match("b+", "aabbbc")            -> ("bbb",)
    match("(a)|(b)", "xb")          -> ("b", None, "b")
    match("x*", "abc")              -> ("",)          (empty match at index 0)
    match("c", "ab")                -> None

Equivalence with Python's re
----------------------------
For every valid pattern P and every text T, `match(P, T)` equals

    m = re.search(P2, T, re.ASCII)
    None if m is None else (m.group(0),) + m.groups()

where P2 is P with every `$` that is an anchor (see below) replaced by `\Z`.
This includes which match is chosen, every group's value, and the treatment
of repeated groups.  The rules below spell this out; when in doubt the
equivalence above is the specification.  The implementation must NOT use the
`re` module (or `_sre`/`sre_*`); it must be its own engine.

Syntax (the whole accepted language; anything else raises ValueError)
---------------------------------------------------------------------
Outside a character class, these characters are special:

    \  .  [  ]  (  )  {  }  *  +  ?  |  ^  $

Every other character (including non-ASCII ones, spaces, newlines and `-`)
is a literal that matches itself, case-sensitively.

    .        any single character except "\n"
    [...]    character class (below)
    \d       an ASCII digit 0-9
    \w       an ASCII letter, ASCII digit or underscore: [A-Za-z0-9_]
    \s       one of the six ASCII whitespace characters " \t\n\r\f\v"
    \c       for c one of  \ . [ ] ( ) { } * + ? | ^ $ -  : the literal c
    ^        matches only at position 0 of the text (zero width)
    $        matches only at position len(text), the very end of the text
             (zero width; unlike Python's `$` it does NOT match before a
             final "\n")
    (R)      capturing group; groups are numbered 1, 2, ... by the position
             of their "(" from the left; R may be empty: "()" is valid
    R|S      alternation; either side may be empty ("a|", "|b", "(|a)")
    X*  X+  X?        greedy: zero-or-more, one-or-more, zero-or-one
    X*? X+? X??       lazy versions

Non-ASCII characters never match \d, \w or \s ("é", "٣" and "\u00a0" do
not); they do match "." and negated classes.

Quantifiers apply to the immediately preceding atom X, which must be a
literal, ".", a class, an escape, or a group.  A quantifier is INVALID
(ValueError) when it has nothing to apply to: at the start of the pattern,
right after "(", right after "|", right after "^" or "$", or right after
another quantifier (so "a**", "a+*", "a*??", "a++", "a?+" are all invalid;
only a single "?" directly after *, + or ? is allowed, making it lazy).
"(?" is therefore invalid, which rules out (?:...), lookaround and flags.

Character classes
-----------------
"[" starts a class and the first unescaped "]" ends it.  A "^" immediately
after "[" negates the class (it then matches any character, including "\n",
that is not in the set); a "^" anywhere else in a class is a literal.
Inside a class the special characters are only  \  ]  [  and  - :

  * an item is a single character other than \ ] [, or an escape:
    \d \w \s (adding their sets) or \c for c in the punctuation list above
    (the literal c);
  * "x-y", where x and y are single-character items (literal or \c), is the
    inclusive range of code points from x to y; x must not be greater than y
    ("[a-a]" is fine, "[z-a]" is invalid);
  * an unescaped "-" is a literal only as the first item (after the optional
    "^") or as the last item right before "]"; anywhere else it must be the
    middle of a range ("[-a]", "[a-]", "[a\-z]" are fine; "[a-c-e]" is
    invalid);
  * a range endpoint may not be \d, \w or \s ("[a-\d]", "[\w-z]" invalid);
  * an unescaped "[" inside a class is invalid;
  * the class must contain at least one item: "[]" and "[^]" are invalid
    (the "]" closes the class; write "[\]]" for a literal bracket).

Errors
------
match raises ValueError, and no other exception, when the pattern is not in
the language above, in particular for:

  * unbalanced parentheses: "(a", "a)", "(()"
  * a dangling quantifier as listed above
  * an empty or unterminated class: "[]", "[^]", "[abc"
  * a bad class range or misplaced "-" as listed above
  * a trailing backslash: "a\"
  * an unknown escape: a backslash followed by any character not listed
    above, e.g. the pattern text \1 (backreference), \b, \n, \t, \D, \A,
    \Z, \x41, \é, or a backslash followed by a space
  * an unescaped "{", "}" or "]" outside a class (so "a{2}", "a{2,3}" and
    "a]" are invalid)

It also raises ValueError if `pattern` or `text` is not a str (None, bytes,
int, ...).  Validation of the pattern happens even when the text is empty.

Matching semantics (as Python's backtracking re)
------------------------------------------------
* Leftmost: the match starting at the smallest index wins.  Among matches
  starting there, the one the priority rules choose wins (it need not be the
  longest): in "R|S" every way of matching R is preferred over S; a greedy
  quantifier prefers one more iteration over stopping, a lazy one prefers
  stopping.
      match("a|ab", "ab")      -> ("a",)
      match("(a|ab)(c|bcd)", "abcd") -> ("abcd", "a", "bcd")
      match("a+?", "aaa")      -> ("a",)
      match("(a+?)b", "aaab")  -> ("aaab", "aaa")
* A group's value is the substring of its most recent successful
  completion within the chosen match; a group inside a repeated group keeps
  its value from an earlier iteration if a later iteration did not pass
  through it:
      match("((a)|b)+", "ab")  -> ("ab", "b", "a")
      match("(a|b)*", "ab")    -> ("ab", "b")
      match("(a)*", "b")       -> ("", None)
* Empty iterations of a repeated GROUP: after an iteration of (R)* / (R)+ /
  (R)*? / (R)+? that matched the empty string, no further iteration is
  attempted (the empty iteration itself counts and its captures stand).  The
  first, mandatory iteration of (R)+ and (R)+? is exempt from this check: one
  more iteration is still attempted after it, even if it was empty.
      match("(a?)*", "aa")     -> ("aa", "")
      match("(a*)+", "b")      -> ("", "")
      match("(a*?)*", "aa")    -> ("", "")
      match("()*", "x")        -> ("", "")

Performance
-----------
The running time must be bounded by a polynomial of low degree, about
O(len(pattern) * len(text)), whatever the pattern: no exponential
backtracking.  Concretely, with len(pattern) <= 200 and len(text) <= 10_000,
every call returns within 2 seconds, including patterns such as

    "(a?)" * 30 + "a" * 30        on "a" * 30
    "(a*)*b"                      on "a" * 10_000
    "(x+x+)+y"                    on "x" * 10_000

and, for a fixed pattern, doubling len(text) roughly doubles the time (it
must not quadruple it).
"""


def match(pattern, text):
    raise NotImplementedError
