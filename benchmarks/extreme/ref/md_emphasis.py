"""md_emphasis: render inline Markdown emphasis, strong emphasis and code spans.

    render(text: str) -> str

`text` must be a `str`; anything else raises TypeError.  Nothing else is
ever an error: every string has exactly one rendering.

This is a subset of the inline rules of CommonMark 0.31.2 (sections 2.4
"Backslash escapes", 6.1 "Code spans", 6.2 "Emphasis and strong emphasis"
and the appendix "Processing emphasis and strong emphasis").  Only the
following inline constructs exist: backslash escapes, code spans, `*`/`_`
emphasis and strong emphasis.  There are NO links, images, autolinks, raw
HTML, entity or numeric character references, hard or soft line breaks and
no block structure: the whole input is one run of inline content.  The
output is the inline HTML alone (no <p> wrapper), and the input is not
stripped or otherwise normalised: every character not consumed by one of
the rules below is copied to the output, HTML-escaped (newlines, tabs,
trailing spaces included).

HTML escaping (applied to ALL copied text, including code span contents
and literal delimiter characters): "&" -> "&amp;", "<" -> "&lt;",
">" -> "&gt;", '"' -> "&quot;".  Nothing else is escaped (in particular
"'" is copied as is).  Because there are no entity references, "&amp;" in
the input renders as "&amp;amp;".

Character classes (used for flanking, below):
  * whitespace: a character of Unicode general category Zs (so U+00A0 and
    U+3000 count), or one of "\\t", "\\n", "\\f", "\\r" (not "\\v").
  * punctuation: a character whose Unicode general category starts with
    "P" (punctuation) or "S" (symbol).  So "$", "+", "<", "|", "~", "£",
    "€", "©" and "→" are all punctuation; letters, digits and "\u00a0"
    are not.
  * The start and the end of the input count as whitespace.
  * ASCII punctuation: exactly the 32 characters
    !"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~

1. Scanning (left to right)
---------------------------
  a. "\\" followed by an ASCII punctuation character: both are consumed and
     the punctuation character is literal text (it can never be a
     delimiter or a backtick string).  "\\" followed by anything else, or
     at the end of the input, is a literal "\\" (only the "\\" is consumed;
     "\\a" -> "\\a", "\\\\*a*" -> "\\<em>a</em>").  There are no line breaks,
     so "\\" before a newline is a literal "\\".
  b. "`": take the maximal run of backticks starting here (length n) -- the
     "opening backtick string".  Search forward from just after it, in the
     raw input, for the first maximal run of backticks of length EXACTLY n
     (runs of any other length are skipped, and backslashes have no effect
     during this search).  If found, everything strictly between the two
     runs is a code span (2) and scanning continues after the closing run.
     If not found, the whole opening run is literal text and scanning
     continues right after it (it is not retried with a shorter length:
     "``foo`" renders as "``foo`").  Because 1a is applied first,
     "\\``a`" is a literal "`" followed by the code span "a".
  c. "*" or "_": take the maximal run of the same character starting here.
     This is a delimiter run (3).  (A run never includes a character that
     was produced by an escape: in "\\***" the run is the last two "*".)
  d. Anything else is literal text.

2. Code spans
-------------
The content is the raw text between the backtick strings: backslash
escapes, "*" and "_" have no meaning inside it.  First every "\\n" in the
content is replaced by a space.  Then, if the content both begins and ends
with a space " " (U+0020 only, not tabs) and is not made up entirely of
spaces, ONE space is removed from the front and ONE from the back.  The
result is HTML-escaped and rendered as "<code>" + content + "</code>".
    "` `` `" -> "<code>``</code>"     "`  `" -> "<code>  </code>"
    "` a`" -> "<code> a</code>"       "`  a  `" -> "<code> a </code>"
    "`a\\`b`" -> "<code>a\\</code>b`"   "`a\\nb`" -> "<code>a b</code>"
Code spans bind tighter than emphasis: "*a `*` b*" -> "<em>a <code>*</code> b</em>".

3. Delimiter runs and flanking (CommonMark 6.2)
-----------------------------------------------
For a delimiter run, let BEFORE be the input character immediately before
the run and AFTER the input character immediately after it (raw input
characters, even if they are part of an escape or a code span; the start /
end of input count as whitespace).
  * left-flanking:  AFTER is not whitespace, and either AFTER is not
    punctuation, or AFTER is punctuation and BEFORE is whitespace or
    punctuation.
  * right-flanking: BEFORE is not whitespace, and either BEFORE is not
    punctuation, or BEFORE is punctuation and AFTER is whitespace or
    punctuation.
  * A "*" run can open iff it is left-flanking, and can close iff it is
    right-flanking.
  * A "_" run can open iff it is left-flanking and (not right-flanking, or
    BEFORE is punctuation); it can close iff it is right-flanking and (not
    left-flanking, or AFTER is punctuation).  So intraword "_" never
    emphasises: "foo_bar_" -> "foo_bar_", while "foo*bar*" ->
    "foo<em>bar</em>".
Each run records its char, its ORIGINAL length, its CURRENT length (number
of characters not yet used), can_open and can_close.

4. Processing emphasis (CommonMark appendix, exactly)
-----------------------------------------------------
All delimiter runs go, in input order, into a delimiter list.
openers_bottom maps each key (char, closer can_open, closer ORIGINAL
length % 3) to a position in the list, initially the very bottom.
current = the first run.  While current exists:
  * if current cannot close: current = next run; continue.
  * Look backwards from the run before current, stopping before reaching
    openers_bottom[key of current], for the nearest run "opener" with the
    same char that can open and is not an "odd match".  It is an odd match
    when (opener can close or current can open) and (opener ORIGINAL
    length + current ORIGINAL length) % 3 == 0 and NOT (both ORIGINAL
    lengths % 3 == 0)  -- the "rule of 3".
  * If an opener is found: use n = 2 characters (strong) if both CURRENT
    lengths are >= 2, else n = 1 (emphasis).  Remove n characters from the
    inner side of each (the end of the opener, the start of the closer),
    and wrap everything between them in <strong>...</strong> (n = 2) or
    <em>...</em> (n = 1).  Every run strictly between opener and closer is
    removed from the list (its characters stay as literal text).  A run
    whose CURRENT length reaches 0 is removed from the list; if that is
    the closer, current = the run after it, otherwise current stays (and
    is tried again).
  * If none is found: set openers_bottom[key of current] to the run just
    before current; if current cannot open, remove it from the list;
    current = the run after it.
Afterwards, the unused characters of every run are literal text.  Tags
inserted later for the same opener/closer pair go INSIDE earlier ones on
the opener side and OUTSIDE on the closer side, which yields proper
nesting: "***a***" -> "<em><strong>a</strong></em>".

Examples:
    "*foo bar*" -> "<em>foo bar</em>"       "a * foo bar*" -> "a * foo bar*"
    "**foo*" -> "*<em>foo</em>"              "*foo**" -> "<em>foo</em>*"
    "*foo**bar**baz*" -> "<em>foo<strong>bar</strong>baz</em>"
    "*foo**bar*" -> "<em>foo**bar</em>"
    "foo***bar***baz" -> "foo<em><strong>bar</strong></em>baz"
    "*(*foo*)*" -> "<em>(<em>foo</em>)</em>"
    "__foo_ bar_" -> "<em><em>foo</em> bar</em>"
    "*£*bravo." -> "*£*bravo."               "\\*a*" -> "*a*"
    "a 'b' & \\"c\\" <d>" -> "a 'b' &amp; &quot;c&quot; &lt;d&gt;"

Size: inputs up to 200,000 characters (including ones made almost
entirely of delimiter runs that never match) must render in well under a
second; the openers_bottom rule is what keeps the search linear.
"""

import unicodedata

_ASCII_PUNCT = set('!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~')


def _esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _ws(c):
    return c is None or c in "\t\n\f\r" or unicodedata.category(c) == "Zs"


def _punct(c):
    return c is not None and unicodedata.category(c)[0] in "PS"


def _backtick_runs(text):
    # map: length -> sorted list of start indexes of maximal backtick runs
    runs, i, n = {}, 0, len(text)
    while i < n:
        if text[i] == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            runs.setdefault(j - i, []).append(i)
            i = j
        else:
            i += 1
    return runs


class _Run:
    __slots__ = ("ch", "orig", "cur", "can_open", "can_close", "pos", "prev", "next", "closes", "opens")


def render(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    import bisect
    runs_by_len = _backtick_runs(text)
    out = []  # str pieces and _Run objects
    delims = []
    i, n = 0, len(text)
    buf = []
    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i + 1] in _ASCII_PUNCT:
                buf.append(_esc(text[i + 1]))
                i += 2
            else:
                buf.append("\\")
                i += 1
        elif c == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            k = j - i
            # the run starting at i may be a tail of a run after an escape; it is still maximal from i
            starts = runs_by_len.get(k, [])
            idx = bisect.bisect_left(starts, j)
            if idx < len(starts):
                e = starts[idx]
                content = text[j:e].replace("\n", " ")
                if len(content) >= 2 and content[0] == " " and content[-1] == " " and content.strip(" "):
                    content = content[1:-1]
                buf.append("<code>" + _esc(content) + "</code>")
                i = e + k
            else:
                buf.append("`" * k)
                i = j
        elif c == "*" or c == "_":
            j = i
            while j < n and text[j] == c:
                j += 1
            before = text[i - 1] if i > 0 else None
            after = text[j] if j < n else None
            lf = not _ws(after) and (not _punct(after) or _ws(before) or _punct(before))
            rf = not _ws(before) and (not _punct(before) or _ws(after) or _punct(after))
            r = _Run()
            r.ch, r.orig, r.cur = c, j - i, j - i
            if c == "*":
                r.can_open, r.can_close = lf, rf
            else:
                r.can_open = lf and (not rf or _punct(before))
                r.can_close = rf and (not lf or _punct(after))
            r.pos, r.closes, r.opens = len(delims), [], []
            delims.append(r)
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(r)
            i = j
        else:
            buf.append(_esc(c))
            i += 1
    if buf:
        out.append("".join(buf))

    for k, r in enumerate(delims):
        r.prev = delims[k - 1] if k else None
        r.next = delims[k + 1] if k + 1 < len(delims) else None

    def unlink(r):
        if r.prev:
            r.prev.next = r.next
        if r.next:
            r.next.prev = r.prev

    bottoms = {}
    cur = delims[0] if delims else None
    while cur is not None:
        if not cur.can_close:
            cur = cur.next
            continue
        key = (cur.ch, cur.can_open, cur.orig % 3)
        bottom = bottoms.get(key, -1)
        op = cur.prev
        while op is not None and op.pos > bottom:
            if op.ch == cur.ch and op.can_open:
                odd = (op.can_close or cur.can_open) and (op.orig + cur.orig) % 3 == 0 and not (
                    op.orig % 3 == 0 and cur.orig % 3 == 0)
                if not odd:
                    break
            op = op.prev
        if op is not None and op.pos > bottom:
            m = 2 if op.cur >= 2 and cur.cur >= 2 else 1
            tag = "strong" if m == 2 else "em"
            op.cur -= m
            cur.cur -= m
            op.opens.append("<" + tag + ">")
            cur.closes.append("</" + tag + ">")
            op.next = cur
            cur.prev = op
            if op.cur == 0:
                unlink(op)
            if cur.cur == 0:
                nxt = cur.next
                unlink(cur)
                cur = nxt
        else:
            bottoms[key] = cur.prev.pos if cur.prev is not None else -1
            nxt = cur.next
            if not cur.can_open:
                unlink(cur)
            cur = nxt

    res = []
    for p in out:
        if isinstance(p, str):
            res.append(p)
        else:
            res.append("".join(p.closes) + p.ch * p.cur + "".join(reversed(p.opens)))
    return "".join(res)
