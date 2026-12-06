"""linediff: minimal line diff, patch application and unified-diff rendering.

Lines are plain Python strings without line terminators (they may be empty or
contain any characters). Two lines are equal iff they are equal as strings.
None of the functions modifies its arguments.

diff_lines(a, b) -> list of (op, line) tuples
    op is one of "=", "-", "+":
      ("=", s)  the line s is in both a and b (consumes one line of a and one of b)
      ("-", s)  the line s of a is removed     (consumes one line of a)
      ("+", s)  the line s of b is added       (consumes one line of b)
    Reading the ops from left to right, the "=" and "-" lines are exactly a, in
    order, and the "=" and "+" lines are exactly b, in order.

    MINIMALITY: the number of "-" ops plus "+" ops must be the smallest possible,
    i.e. len(a) + len(b) - 2 * LCS(a, b) where LCS is the length of the longest
    common subsequence.

    TIE-BREAK (makes the result unique): among all scripts with the minimal
    number of edits, return the one whose sequence of op symbols is
    lexicographically smallest when the symbols are ordered "=" < "-" < "+".
    Consequences: inside each maximal run of non-"=" ops all "-" ops come before
    all "+" ops, and a match is always taken as early as possible.
    Examples:
      diff_lines(["A", "B"], ["B", "A"])
          == [("-", "A"), ("=", "B"), ("+", "A")]
      diff_lines(["x", "x"], ["x"])  == [("=", "x"), ("-", "x")]
      diff_lines(["x"], ["x", "x"])  == [("=", "x"), ("+", "x")]
      diff_lines(["a", "b", "c", "d"], ["a", "X", "Y", "d"])
          == [("=", "a"), ("-", "b"), ("-", "c"), ("+", "X"), ("+", "Y"), ("=", "d")]
    diff_lines([], []) == []. Inputs of a couple of thousand lines must work
    (no recursion depth problems).

apply_diff(a, ops) -> list of str
    Rebuilds b from a and ops (any iterable of 2-item sequences (op, line), not
    only minimal ones): "=" checks that the next unconsumed line of a equals
    line and appends it; "-" checks the same but appends nothing; "+" appends
    line without touching a. Raises ValueError when
      * a "=" or "-" line differs from the next line of a,
      * an op needs a line of a but a is exhausted,
      * after all ops some lines of a are left unconsumed,
      * an op symbol is not one of "=", "-", "+".
    Examples:
      apply_diff(["a"], [("-", "a"), ("+", "a")]) == ["a"]
      apply_diff([], []) == []
      apply_diff(["a"], []) raises ValueError (a not fully consumed)
      apply_diff(["a"], [("=", "b")]) raises ValueError

unified(a, b, context=3) -> list of str
    Unified diff body of a -> b, WITHOUT the "---"/"+++" file headers, built from
    the diff_lines(a, b) script. Returns [] when a == b. context is the number of
    unchanged lines shown around changes; context=0 is allowed; a negative
    context raises ValueError.
    * A "change" is a maximal run of non-"=" ops. Two consecutive changes are put
      in the same hunk when the number of "=" lines between them is <= 2*context,
      otherwise they are separate hunks (with context=0 every change is its own
      hunk). A hunk is its changes plus up to `context` "=" lines before the
      first change and after the last change (fewer at the start/end of the file).
    * Each hunk starts with the header "@@ -OL,OS +NL,NS @@" where OS / NS are
      the number of old (a) / new (b) lines in the hunk ("=" and "-" lines count
      as old, "=" and "+" lines as new). Both ",S" parts are ALWAYS printed,
      also when S is 1 (e.g. "@@ -1,1 +1,1 @@").
      OL / NL are 1-based line numbers of the first old / new line of the hunk.
      When OS (or NS) is 0 the range is empty and its start is the number of the
      line BEFORE the gap, i.e. the count of old (new) lines that precede the
      hunk (0 at the start of the file): "-0,0", "+3,0".
    * Hunk body lines: " " + line for "=", "-" + line for "-", "+" + line for
      "+", in script order (the line text is appended verbatim, so an empty line
      gives just the prefix character).
    Examples:
      unified(["a"], ["b"]) == ["@@ -1,1 +1,1 @@", "-a", "+b"]
      unified([], ["x", "y"]) == ["@@ -0,0 +1,2 @@", "+x", "+y"]
      unified(["x", "y"], []) == ["@@ -1,2 +0,0 @@", "-x", "-y"]
      unified(["p", "q", "r"], ["p", "q", "N", "r"], context=0)
          == ["@@ -2,0 +3,1 @@", "+N"]
      unified(["p", "q", "r"], ["p", "r"], context=0)
          == ["@@ -2,1 +1,0 @@", "-q"]
      unified(["A", "B"], ["B", "A"]) == ["@@ -1,2 +1,2 @@", "-A", " B", "+A"]
      With context=1, changes at lines 2 and 5 of l1..l8 (gap of 2 "=" lines)
      give ONE hunk "@@ -1,6 +1,6 @@"; changes at lines 2 and 6 (gap of 3) give
      TWO hunks "@@ -1,3 +1,3 @@" and "@@ -5,3 +5,3 @@".
"""


def diff_lines(a, b):
    raise NotImplementedError


def apply_diff(a, ops):
    raise NotImplementedError


def unified(a, b, context=3):
    raise NotImplementedError
