"""semver_range: does a version satisfy a node-semver-style range?

    satisfies(version: str, range_text: str) -> bool

Both arguments must be `str`; anything else raises TypeError.  Both
arguments are validated COMPLETELY before any matching: if either is invalid
(see the grammars below) the function raises ValueError, even when an earlier
part of the range would already match.  No other exception type is raised
for any `str` input.

All syntax is ASCII.  "digit" means one of 0-9 (ASCII only; characters such
as "١" or "１" are invalid), "letter" means A-Z or a-z.

Versions (SemVer 2.0)
---------------------
A version is   MAJOR "." MINOR "." PATCH [ "-" PRERELEASE ] [ "+" BUILD ]

  * MAJOR, MINOR, PATCH: one or more digits with no leading zero ("0" is
    fine, "01" is invalid).  There is no size limit: "1.0.123456789012345678901"
    is valid, numbers with tens of thousands of digits are valid, and numbers
    compare as integers of any size (the same holds for numeric prerelease
    identifiers and for the M+1, m+1, p+1 bounds below).
  * PRERELEASE: one or more identifiers separated by ".".  Each identifier is
    non-empty and consists of digits, letters and "-".  An identifier made of
    digits only is NUMERIC and must not have a leading zero ("0" ok, "01"
    invalid); any other identifier ("0a", "-1", "01-x", "alpha") is
    ALPHANUMERIC and may start with any allowed character.
  * BUILD: one or more non-empty identifiers of digits, letters and "-",
    separated by "."; leading zeros are allowed in build identifiers.
  * Nothing else is allowed: no whitespace anywhere in `version`, no leading
    "v" or "=", no missing or extra parts ("1.2", "1.2.3.4"), no empty
    identifiers ("1.2.3-", "1.2.3-a..b", "1.2.3+").

Precedence (ordering) follows SemVer 2.0:
  1. Compare MAJOR, MINOR, PATCH numerically, in that order.
  2. If those are equal, a version WITH a prerelease is LOWER than the same
     version without one (1.0.0-alpha < 1.0.0).
  3. Two prereleases are compared identifier by identifier, left to right:
     two numeric identifiers compare numerically; two alphanumeric
     identifiers compare by ASCII code order ("B" < "a", "rc" < "rc1");
     a numeric identifier is always lower than an alphanumeric one.
     If all shared identifiers are equal, the one with MORE identifiers is
     higher.  Example chain:
       1.0.0-0 < 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta
       < 1.0.0-beta.2 < 1.0.0-beta.11 < 1.0.0-rc.1 < 1.0.0
  4. BUILD is ignored completely: 1.2.3+a and 1.2.3+b are equal, and a
     version's build never affects any comparison.

Ranges
------
    range       = set *( "||" set )
    set         = hyphen-range | term *( SEP term )

SEP is a run of one or more spaces or tabs (only U+0020 and U+0009; any
other whitespace such as newline or no-break space is invalid).  Spaces and
tabs at the start or end of `range_text`, and around each "||", are
ignored.  Every set must be non-empty, so "", "  ", "1.2.3 ||", "|| 1.2.3"
and "1.2.3 |||| 2.0.0" are invalid; a single "|" is invalid.

A version satisfies the range when it satisfies AT LEAST ONE set (OR).  It
satisfies a set when it satisfies EVERY comparator the set expands to (AND),
subject to the prerelease rule below.

Partial versions.  Range terms use a PARTIAL version:

    partial = part [ "." part [ "." part [ "-" PRERELEASE ] [ "+" BUILD ] ] ]
    part    = number (no leading zero, as above) | "x" | "X" | "*"

"x", "X" and "*" are WILDCARDS, and a missing part counts as a wildcard
("1" is the same as "1.x" and "1.x.x").  Once a part is a wildcard every
later part must be a wildcard or missing ("1.x.3", "*.2" are invalid).
PRERELEASE and BUILD are only allowed after three numeric parts
("1.2.x-beta", "1.2-beta" are invalid).  PRERELEASE and BUILD follow the
version rules above.

Terms.  A term is an optional operator IMMEDIATELY followed (no whitespace)
by a partial:

    operator = "<" | "<=" | ">" | ">=" | "=" | "^" | "~"

Anything else is invalid, including "", a bare operator (">="), whitespace
after an operator (">= 1.2.3" is the two terms ">=" and "1.2.3", and ">=" is
invalid), and other spellings ("==1", "=>1", "~>1", "v1.2.3", "<>1").

Hyphen ranges.  A set whose terms are exactly  A, "-", B  (three
SEP-separated tokens, the middle one a lone "-") is a hyphen range; A and B
are partials with NO operator.  A "-" token anywhere else makes the range
invalid ("1.2.3 -", "- 1.2.3", "1 - 2 - 3", "1 - 2 3", ">1 - 2").  Note
that "1.2.3-2.0.0" (no spaces) is not a hyphen range: it is the exact
version 1.2.3 with prerelease "2.0.0".

Expansion into comparators
--------------------------
Every set expands to a list of primitive comparators  OP V  where OP is one
of <, <=, >, >=, = and V is a full version (build dropped).  A version
satisfies "OP V" when it compares to V that way by the precedence above.
In the table, M, m, p are numbers; a row written "*" covers every partial
whose first part is a wildcard ("*", "x", "X", "x.x.x", ...); a row "M"
covers a number followed by wildcard or missing parts ("1", "1.x", "1.X.*");
a row "M.m" covers two numbers followed by a wildcard or nothing ("1.2",
"1.2.x"); "M.m.p-pre" is a full partial, where "-pre" is its prerelease if
any (kept in the expansion; build is dropped).  "-0" is the literal
prerelease "0", the lowest possible prerelease, so "<2.0.0-0" excludes 2.0.0
and every 2.0.0 prerelease.  M+1 etc. are integer increments.

    term            expands to
    ----            ----------
    *  (also =*)    >=0.0.0
    M               >=M.0.0  <(M+1).0.0-0
    M.m             >=M.m.0  <M.(m+1).0-0
    M.m.p-pre       =M.m.p-pre                  (same with "=")

    >*              <0.0.0-0                    (matches nothing)
    >M              >=(M+1).0.0
    >M.m            >=M.(m+1).0
    >M.m.p-pre      >M.m.p-pre

    >=*             >=0.0.0
    >=M             >=M.0.0
    >=M.m           >=M.m.0
    >=M.m.p-pre     >=M.m.p-pre

    <*              <0.0.0-0                    (matches nothing)
    <M              <M.0.0-0
    <M.m            <M.m.0-0
    <M.m.p-pre      <M.m.p-pre

    <=*             >=0.0.0
    <=M             <(M+1).0.0-0
    <=M.m           <M.(m+1).0-0
    <=M.m.p-pre     <=M.m.p-pre

    ~*              >=0.0.0
    ~M              >=M.0.0  <(M+1).0.0-0
    ~M.m            >=M.m.0  <M.(m+1).0-0
    ~M.m.p-pre      >=M.m.p-pre  <M.(m+1).0-0

    ^*              >=0.0.0
    ^M              >=M.0.0  <(M+1).0.0-0          (also when M is 0)
    ^M.m            >=M.m.0  <(M+1).0.0-0          if M > 0
                    >=0.m.0  <0.(m+1).0-0          if M = 0
    ^M.m.p-pre      >=M.m.p-pre  <(M+1).0.0-0      if M > 0
                    >=0.m.p-pre  <0.(m+1).0-0      if M = 0 and m > 0
                    >=0.0.p-pre  <0.0.(p+1)-0      if M = 0 and m = 0

Hyphen range "A - B" expands to a lower bound from A and an upper bound
from B:
    A = *           >=0.0.0         B = *          (no upper bound)
    A = M           >=M.0.0         B = M          <(M+1).0.0-0
    A = M.m         >=M.m.0         B = M.m        <M.(m+1).0-0
    A = M.m.p-pre   >=M.m.p-pre     B = M.m.p-pre  <=M.m.p-pre

The expansion of a set is the concatenation of the expansions of its terms.

Prerelease rule
---------------
A version WITHOUT a prerelease satisfies a set when it satisfies every
comparator of the expansion.  A version WITH a prerelease satisfies a set
only if it satisfies every comparator AND at least one comparator of that
set's expansion has a version V that has a prerelease and the same MAJOR,
MINOR and PATCH as the version being tested.  Examples:

    satisfies("1.2.3-beta", ">=1.2.3-alpha")          True
    satisfies("1.2.4-beta", ">=1.2.3-alpha")          False (other M.m.p)
    satisfies("1.2.3-beta", ">1.0.0")                 False (no prerelease comparator)
    satisfies("1.0.0-beta", "*")                      False
    satisfies("1.2.3-beta", ">1.0.0 <=1.2.3-rc")      True  (second comparator)
    satisfies("1.2.3-beta", ">1.0.0 || >=1.2.3-a")    True  (second set)
    satisfies("1.2.3-beta", "^1.2.3-alpha")           True
    satisfies("2.0.0-alpha", "^1.2.3")                False ("<2.0.0-0" fails)

More examples
-------------
    satisfies("1.2.3", "1.2.3")               True
    satisfies("1.2.3+build.5", "=1.2.3+x")    True  (build ignored)
    satisfies("0.2.5", "^0.2.3")              True
    satisfies("0.3.0", "^0.2.3")              False
    satisfies("0.0.4", "^0.0.3")              False
    satisfies("1.3.0", "~1.2.3")              False
    satisfies("2.3.9", "1.2.3 - 2.3")         True
    satisfies("2.4.0", "1.2.3 - 2.3")         False
    satisfies("1.0.0", "<1")                  False
    satisfies("1.9.9", "<=1")                 True
    satisfies("1.0.0", ">1")                  False
    satisfies("3.0.0", "1.x || >=2.5.0 <3")   False
    satisfies("1.2.3", "1.2.3-2.0.0")         False (exact prerelease version)
    satisfies("v1.2.3", "*")                  ValueError
    satisfies("1.2.3", ">= 1.2.3")            ValueError

Size: version and range strings of up to 100,000 characters (numbers of
thousands of digits, ranges with thousands of sets) must be handled in well
under a second; the work must be roughly linear in the input length.
"""


def satisfies(version: str, range_text: str) -> bool:
    raise NotImplementedError
