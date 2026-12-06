"""patch_apply: apply a single-file unified diff to a text.

    apply_patch(original, diff) -> str

`original` is the old file content and `diff` a unified diff of one file; both
are str.  The result is the new file content.  Every problem (a malformed
diff, a hunk that cannot be placed) raises ValueError and nothing else.

Lines of the original
---------------------
The original is cut into lines ONLY after "\\n".  A line ending in "\\r\\n" has
terminator "\\r\\n", any other line ending in "\\n" has terminator "\\n", and a
non-empty tail after the last "\\n" is a final line with NO terminator.  The
line's text is the line without its terminator.  No other character ends a
line ("\\r" alone, "\\x0b", "\\x0c", "\\x1c", "\\u2028" ... are ordinary text).
"" has no lines; "a" has one line (no terminator); "a\\n" has one line.

The file's newline is the terminator of the first line of the original that
has one ("\\r\\n" or "\\n"), or "\\n" if no line has one.

Lines of the diff
-----------------
The diff is cut on "\\n" only; if it ends with "\\n" the empty piece after the
last "\\n" is dropped.  Then ONE trailing "\\r", if present, is removed from each
piece.  (So a diff may use LF or CRLF line ends.)

Structure:
  * Optional file header: a line starting with "--- " immediately followed by
    a line starting with "+++ " (the file names are ignored).  If the first
    line starts with "--- " the second must start with "+++ ".
  * Then one or more hunks, back to back.  Nothing else may appear: any other
    line where a hunk header is expected (an empty line, "diff --git ...",
    "+++ " alone, text after the last hunk) makes the diff malformed.

A hunk header matches   @@ -A[,B] +C[,D] @@   exactly (single spaces; A, B,
C, D are ASCII decimal integers, leading zeros allowed) and may be followed by a space and any text
(e.g. "@@ -3,4 +3,5 @@ def f():"), which is ignored.  An omitted count (B or
D) is 1.  C is not used.  A = 0 is allowed only when B = 0.

The body follows the header.  Each body line starts with:
    " "  context: in the old and the new text
    "-"  removal: in the old text only
    "+"  addition: in the new text only
the line's text is everything after that first character.  A completely
empty body line counts as a context line with empty text.  The body has
exactly B old-side lines (context + removals) and D new-side lines (context +
additions); the hunk ends as soon as both counts are reached.  A line with
another first character, or the diff ending before both counts are reached,
makes the diff malformed.  A hunk with B = 0 and D = 0 is malformed.

"No newline" markers: a line starting with "\\" (conventionally
"\\ No newline at end of file"; the rest of the line is ignored) says that
the body line just before it has no terminator.  It applies to the old side
if that line is "-", to the new side if "+", to both if " ".  A marker is
malformed unless it directly follows a body line of its hunk (it may come
right after the last counted body line; it may not follow another marker or
a header).  After a marker for a side, no further line of that side may
follow in the hunk.  A hunk containing a marker must be the last hunk.

Hunk order: the stated position of a hunk is P = A - 1 when B > 0 (the
0-based index of its first old line), and P = A when B = 0 (the lines are
inserted after line A; A = 0 means at the start).  Each hunk must satisfy
P >= P_prev + B_prev for the hunk before it; otherwise (out of order or
overlapping) the diff is malformed.

Placing a hunk
--------------
Let n be the number of original lines and L the end of the previous hunk's
placement (L = 0 for the first hunk; after a hunk placed at Q, L = Q + B).
A hunk MATCHES at position Q when L <= Q <= n - B and:
  1. its old-side lines equal the texts of original lines Q .. Q+B-1 exactly
     (no whitespace or case folding; terminators are not compared), and
  2. end-of-file agreement, with "reaches the end" meaning Q + B == n:
     - an old-side marker requires that the hunk reaches the end and the
       original's last line has no terminator;
     - without an old-side marker, the hunk must NOT reach the end of an
       original whose last line has no terminator (this also forbids an
       insertion, B = 0, at the end of such a file);
     - a new-side marker requires that the hunk reaches the end.
Positions are tried in the order P, P+1, P-1, P+2, P-2, P+3, ... skipping
any outside L..n-B, until both directions have left that range; the FIRST
position that matches is used.  If none matches, ValueError.

Hunks are placed in diff order, each against the original (positions are
original line indexes; earlier hunks do not shift later ones).

Output
------
The result is the original with each placed hunk's old lines replaced by its
new side:
  * Original lines outside hunks are copied unchanged, terminators included.
  * A context line is copied from the original line it matched, with that
    line's own terminator.
  * An added line gets the file's newline, except the last new-side line of
    a hunk with a new-side marker, which gets no terminator.

Examples
--------
    apply_patch("a\\nb\\nc\\n", "@@ -2 +2 @@\\n-b\\n+B\\n")        -> "a\\nB\\nc\\n"
    apply_patch("x\\na\\nb\\n", "@@ -1,2 +1,2 @@\\n a\\n-b\\n+B\\n")  -> "x\\na\\nB\\n"
        (stated position 0 does not match; position 1 does)
    apply_patch("a\\r\\nb\\r\\n", "@@ -1,2 +1,3 @@\\n a\\n+n\\n b\\n")   -> "a\\r\\nn\\r\\nb\\r\\n"
    apply_patch("", "@@ -0,0 +1,2 @@\\n+a\\n+b\\n\\\\ No newline at end of file\\n")
                                                              -> "a\\nb"
    apply_patch("a", "@@ -1 +1 @@\\n-a\\n\\\\ No newline at end of file\\n+a\\n")
                                                              -> "a\\n"
    apply_patch("a", "@@ -1 +1 @@\\n-a\\n+b\\n")                -> ValueError
        (the old side claims "a" ends with a newline)
    apply_patch("a\\n", "@@ -1 +1 @@\\n-A\\n+b\\n")              -> ValueError
"""


def apply_patch(original: str, diff: str) -> str:
    raise NotImplementedError
