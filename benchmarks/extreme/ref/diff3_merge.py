"""diff3_merge: line-based three-way merge (diff3 -m style).

    merge(base: str, ours: str, theirs: str) -> tuple[str, bool]

Returns (merged_text, had_conflict).  All three arguments must be `str`;
anything else raises TypeError.  No other exception is ever raised.
The result is fully determined by the rules below; follow them exactly.

1. Lines
--------
A text is split into lines after every "\\n"; each line keeps its "\\n".
The last line may lack "\\n" (when the text does not end with "\\n").
"" has zero lines; "\\n" has one line ("\\n"); "a" has one line ("a").
ONLY "\\n" ends a line: "\\r", "\\r\\n"'s "\\r", "\\x0b", "\\x0c", "\\x1c",
"\\x85", "\\u2028" etc. are ordinary characters that stay inside the line
(so do not use str.splitlines).  Lines are compared as exact strings, so
"a\\n", "a\\r\\n", "a" (no newline) and "a \\n" are four different lines.
No whitespace or newline normalisation of any kind is done.

2. Two-way diff (LCS), applied to (base, ours) and to (base, theirs)
--------------------------------------------------------------------
For lines A[0..n) (base) and B[0..m) (the side), let L[i][j] be the length
of a longest common subsequence of A[i:] and B[j:] (L[n][j] = L[i][m] = 0).
The matching is found by this walk, starting at i = j = 0:
    while i < n and j < m:
        if A[i] == B[j]:              match base line i with side line j;
                                      i += 1; j += 1
        elif L[i+1][j] >= L[i][j+1]:  i += 1     (ties skip the BASE line)
        else:                         j += 1
This gives a strictly increasing set of matched pairs (i, j).  Use exactly
this walk; other LCS choices (another tie rule, trimming a common suffix
first, a Myers/patience diff, difflib) can match different lines and give
a different result.  Write MO[i] / MT[i] for the ours / theirs line
matched with base line i (undefined if base line i is unmatched).

3. Chunks
---------
Keep three positions o, a, t (base, ours, theirs), all starting at 0.
Repeat until o == n, a == len(ours lines) and t == len(theirs lines):
  * Let k be the smallest base index k >= o such that both MO[k] and MT[k]
    are defined.  If there is none, use k = n, MO[k] = number of ours lines,
    MT[k] = number of theirs lines.
  * If k > o or MO[k] > a or MT[k] > t, emit an UNSTABLE chunk made of
    base[o:k], ours[a:MO[k]], theirs[t:MT[k]], and set o, a, t = k,
    MO[k], MT[k].
  * Then, while o < n and MO[o] == a and MT[o] == t (the same line in all
    three), that line is STABLE: output it and advance o, a, t by one.
An unstable chunk with base part B, ours part X and theirs part Y
(lists of lines) is resolved in this order:
  1. X == B (only theirs changed):         output Y
  2. else Y == B (only ours changed):      output X
  3. else X == Y (same change on both):    output X   (no conflict)
  4. else CONFLICT: output the block below and set had_conflict.
Consequences worth noting: changes on adjacent lines (no stable line
between them) are ONE unstable chunk and conflict; both sides inserting
different text at the same place conflicts; both sides deleting the same
lines is clean.

4. Conflict block
-----------------
    "<<<<<<< ours\\n"   + X-section
    "||||||| base\\n"   + B-section
    "=======\\n"        + Y-section
    ">>>>>>> theirs\\n"
Each section is its lines concatenated; if a section is non-empty and its
last line does not end with "\\n", one "\\n" is appended to that section
(only inside conflict blocks; clean output is copied byte for byte).
Empty sections stay empty (two marker lines are then adjacent).  The base
section is always present, even when empty.  The four marker lines are
exactly as shown, with no file names or other text.

5. Result
---------
merged_text is the concatenation of everything output, in order;
had_conflict is True iff at least one conflict block was output.
Examples:
    merge("", "", "") -> ("", False)
    merge("a\\nb\\nc\\n", "A\\nb\\nc\\n", "a\\nb\\nC\\n") -> ("A\\nb\\nC\\n", False)
    merge("a\\n", "a\\nx\\n", "a\\ny\\n") ->
        ("a\\n<<<<<<< ours\\nx\\n||||||| base\\n=======\\ny\\n>>>>>>> theirs\\n", True)
    merge("a\\nb\\n", "a\\nb", "a\\nb\\n") -> ("a\\nb", False)

Size: inputs up to 400 lines each must merge in well under 5 seconds.
"""


def _lines(s):
    out = s.split("\n")
    last = out.pop()
    out = [x + "\n" for x in out]
    if last:
        out.append(last)
    return out


def _match(A, B):
    n, m = len(A), len(B)
    L = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        Li, Ln, ai = L[i], L[i + 1], A[i]
        for j in range(m - 1, -1, -1):
            Li[j] = Ln[j + 1] + 1 if ai == B[j] else (Ln[j] if Ln[j] >= Li[j + 1] else Li[j + 1])
    M = {}
    i = j = 0
    while i < n and j < m:
        if A[i] == B[j]:
            M[i] = j
            i += 1
            j += 1
        elif L[i + 1][j] >= L[i][j + 1]:
            i += 1
        else:
            j += 1
    return M


def merge(base: str, ours: str, theirs: str) -> tuple[str, bool]:
    if not all(isinstance(x, str) for x in (base, ours, theirs)):
        raise TypeError("merge() arguments must be str")
    B, X, Y = _lines(base), _lines(ours), _lines(theirs)
    MO, MT = _match(B, X), _match(B, Y)
    n = len(B)
    out, conflict = [], False
    o = a = t = 0
    while o < n or a < len(X) or t < len(Y):
        k = o
        while k < n and not (k in MO and k in MT):
            k += 1
        ka, kt = (MO[k], MT[k]) if k < n else (len(X), len(Y))
        if k > o or ka > a or kt > t:
            b, x, y = B[o:k], X[a:ka], Y[t:kt]
            if x == b:
                out += y
            elif y == b or x == y:
                out += x
            else:
                conflict = True
                out.append("<<<<<<< ours\n")
                for sec, marker in ((x, "||||||| base\n"), (b, "=======\n"), (y, ">>>>>>> theirs\n")):
                    out += sec
                    if sec and not sec[-1].endswith("\n"):
                        out.append("\n")
                    out.append(marker)
            o, a, t = k, ka, kt
        while o < n and MO.get(o) == a and MT.get(o) == t:
            out.append(B[o])
            o, a, t = o + 1, a + 1, t + 1
    return "".join(out), conflict
