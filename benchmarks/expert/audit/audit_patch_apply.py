"""Audit for apply_patch (patch_apply.py). Oracle: round trips through an independent unified-diff generator built on
difflib.SequenceMatcher (the expected result is the target text the diff was made from), plus hand-worked cases."""
import difflib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from patch_apply import apply_patch  # noqa: E402

a = Audit()
R = a.rng
# Line texts: duplicates on purpose, plus characters that str.splitlines() would treat as line breaks.
ALPHABET = ["a", "b", "c", "", " ", "a ", "x\x0by", "p\x0cq", "r\x1cs", "u v", "w\x85z", "m\rn", "é", "-a", "+b",
            "@@ x", "\\ not a marker", "--- a", "+++ b"]


def split(text):
    """Independent line split: [(text, terminator)] cut only after '\\n'."""
    pieces = text.split("\n")
    out = [(p[:-1], "\r\n") if p.endswith("\r") else (p, "\n") for p in pieces[:-1]]
    return out + ([(pieces[-1], "")] if pieces[-1] else [])


def make_diff(old, new, ctx, header=True, crlf=False, cr_body=False, short_counts=True):
    """Unified diff of old -> new. A last line without terminator is a different line from the same text with one."""
    A, B = split(old), split(new)
    ka = [t + ("\0" if e == "" else "") for t, e in A]
    kb = [t + ("\0" if e == "" else "") for t, e in B]
    lines = ["--- a/f.txt", "+++ b/f.txt"] if header else []
    groups = list(difflib.SequenceMatcher(None, ka, kb, autojunk=False).get_grouped_opcodes(ctx))
    assert groups, "texts are equal"
    tail = "\r" if cr_body else ""

    def body(kind, text, noeol):
        lines.append(kind + text + tail)
        if noeol:
            lines.append("\\ No newline at end of file")

    for group in groups:
        i1, i2, j1, j2 = group[0][1], group[-1][2], group[0][3], group[-1][4]
        b, d = i2 - i1, j2 - j1
        pa, pc = (i1 + 1 if b else i1), (j1 + 1 if d else j1)
        old_r = f"{pa}" if b == 1 and short_counts and R.random() < 0.5 else f"{pa},{b}"
        new_r = f"{pc}" if d == 1 and short_counts and R.random() < 0.5 else f"{pc},{d}"
        lines.append(f"@@ -{old_r} +{new_r} @@" + (" ctx text" if R.random() < 0.2 else ""))
        for tag, x1, x2, y1, y2 in group:
            if tag == "equal":
                for k in range(x1, x2):
                    body(" ", A[k][0], A[k][1] == "")
            else:
                for k in range(x1, x2):
                    body("-", A[k][0], A[k][1] == "")
                for k in range(y1, y2):
                    body("+", B[k][0], B[k][1] == "")
    return ("\r\n" if crlf else "\n").join(lines) + ("\r\n" if crlf else "\n")


def text_of(items, nl, open_end):
    s = "".join(t + nl for t in items)
    return s[:-len(nl)] if open_end and items else s


def edit(items, pool):
    out = list(items)
    for _ in range(R.randint(1, 4)):
        op = R.random()
        k = R.randint(0, len(out))
        if op < 0.4:
            out[k:k] = [R.choice(pool) for _ in range(R.randint(1, 3))]
        elif op < 0.7 and out:
            del out[k:k + R.randint(1, 3)]
        elif out:
            out[min(k, len(out) - 1)] = R.choice(pool)
    return out


def pair(nl, max_len=25):
    while True:
        old = [R.choice(ALPHABET) for _ in range(R.randint(0, max_len))]
        new = edit(old, ALPHABET)
        o = text_of(old, nl, R.random() < 0.3)
        n = text_of(new, nl, R.random() < 0.3)
        # the file's newline comes from the original; with CRLF the original needs a terminated line
        if split(o) != split(n) and (nl == "\n" or "\n" in o):
            return o, n


def round_trip(nl, trials, **kw):
    for _ in range(trials):
        old, new = pair(nl)
        d = make_diff(old, new, R.randint(0, 3), header=R.random() < 0.5, **kw)
        expect(apply_patch(old, d), new, (old, d))


@a.rule("round_trip_lf")
def _():
    round_trip("\n", 600)


@a.rule("round_trip_crlf_original_preserved")
def _():
    round_trip("\r\n", 400)
    round_trip("\r\n", 200, cr_body=True)


@a.rule("diff_with_crlf_line_ends")
def _():
    round_trip("\n", 200, crlf=True)
    round_trip("\r\n", 200, crlf=True)


@a.rule("no_newline_markers")
def _():
    cases = [("a", "@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+a\n", "a\n"),
             ("a\n", "@@ -1 +1 @@\n-a\n+a\n\\ No newline at end of file\n", "a"),
             ("x\na", "@@ -1,2 +1,2 @@\n-x\n+y\n a\n\\ No newline at end of file\n", "y\na"),
             ("x\na", "@@ -2 +2,2 @@\n-a\n\\ whatever text\n+a\n+b\n", "x\na\nb\n"),
             ("x\r\na", "@@ -2 +2 @@\n-a\n\\ No newline at end of file\n+b\n", "x\r\nb\r\n"),
             ("a\nb", "@@ -1,2 +1 @@\n a\n-b\n\\ No newline at end of file\n", "a\n"),
             ("a\nb", "@@ -1,2 +0,0 @@\n-a\n-b\n\\ No newline at end of file\n", ""),
             # an insertion may not follow an open last line: P=1 fails, P+1 is out of range, P-1=0 matches
             ("a", "@@ -1,0 +2 @@\n+b\n", "b\na")]
    for old, d, want in cases:
        expect(apply_patch(old, d), want, (old, d))
    for old, d in [("a", "@@ -1 +1 @@\n-a\n+b\n"),                       # old side claims a newline
                   ("a\n", "@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n"),   # old side denies it
                   ("a\nb\n", "@@ -1 +1 @@\n-a\n+c\n\\ No newline at end of file\n")]:  # new marker not at end
        raises(lambda: apply_patch(old, d), ValueError, (old, d))


@a.rule("line_split_only_on_lf")
def _():
    for t in ["x\x0by", "u v", "w\x85z", "m\rn", "p\x0cq", "r\x1cs"]:
        expect(apply_patch(f"{t}\nk\n", f"@@ -1,2 +1,2 @@\n {t}\n-k\n+K\n"), f"{t}\nK\n", repr(t))
        expect(apply_patch(f"k\n{t}\n", f"@@ -1 +1 @@\n-k\n+{t}\n"), f"{t}\n{t}\n", repr(t))


@a.rule("offset_search_finds_shifted_hunks")
def _():
    for _ in range(300):
        nl = R.choice(["\n", "\r\n"])
        old = [f"L{i}" for i in range(R.randint(3, 40))]
        new = edit(old, [f"N{i}" for i in range(50)])
        if new == old:
            continue
        open_end = R.random() < 0.3
        o, n = text_of(old, nl, open_end), text_of(new, nl, open_end and R.random() < 0.7)
        d = make_diff(o, n, R.randint(1, 3))
        shift = R.randint(-5, 8)
        if shift >= 0:
            pre = "".join(f"P{i}{nl}" for i in range(shift))
            expect(apply_patch(pre + o, d), pre + n, (pre + o, d))
        else:
            k = -shift
            first = int(d.split("@@ -")[1].split(",")[0].split(" ")[0])
            if first - 1 >= k and len(old) > k + 3:  # the first hunk (context included) starts after the cut
                cut = len("".join(f"L{i}{nl}" for i in range(k)))
                expect(apply_patch(o[cut:], d), n[cut:], (o[cut:], d))


@a.rule("search_order_nearest_plus_first")
def _():
    expect(apply_patch("q\na\nq\na\nq\n", "@@ -3 +3 @@\n-a\n+B\n"), "q\na\nq\nB\nq\n", "+1 before -1")
    expect(apply_patch("q\na\nq\nq\na\n", "@@ -3 +3 @@\n-a\n+B\n"), "q\nB\nq\nq\na\n", "-1 before +2")
    expect(apply_patch("a\nq\nq\nq\nq\nq\nq\n", "@@ -6 +6 @@\n-a\n+B\n"), "B\nq\nq\nq\nq\nq\nq\n", "far below")
    expect(apply_patch("q\nq\na\n", "@@ -9,1 +9,1 @@\n-a\n+B\n"), "q\nq\nB\n", "stated beyond the end")
    expect(apply_patch("a\na\na\n", "@@ -2 +2 @@\n-a\n+B\n"), "a\nB\na\n", "stated position wins")


@a.rule("hunks_placed_in_order_against_original")
def _():
    # Each hunk is placed in the original at or after the end of the previous one.
    d = "@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -3 +3 @@\n-a\n+A\n"
    expect(apply_patch("a\nb\na\nb\n", d), "a\nB\nA\nb\n", "adjacent")
    expect(apply_patch("a\nb\nc\na\n", "@@ -1 +1 @@\n-a\n+X\n@@ -2,0 +3 @@\n+new\n@@ -4 +5 @@\n-a\n+Y\n"),
           "X\nb\nnew\nc\nY\n", "three hunks")
    raises(lambda: apply_patch("a\nb\n", "@@ -2 +2 @@\n-b\n+B\n@@ -2,0 +3 @@\n+c\n@@ -1 +1 @@\n-a\n+A\n"),
           ValueError, "out of order")


@a.rule("insertion_positions")
def _():
    expect(apply_patch("a\nb\n", "@@ -0,0 +1 @@\n+s\n"), "s\na\nb\n", "at start")
    expect(apply_patch("a\nb\n", "@@ -1,0 +2 @@\n+m\n"), "a\nm\nb\n", "after line 1")
    expect(apply_patch("a\nb\n", "@@ -2,0 +3,2 @@\n+e\n+f\n"), "a\nb\ne\nf\n", "at end")
    expect(apply_patch("", "@@ -0,0 +1,2 @@\n+a\n+b\n"), "a\nb\n", "creation")
    expect(apply_patch("", "@@ -0,0 +1 @@\n+a\n\\ No newline at end of file\n"), "a", "creation, open end")
    expect(apply_patch("a\r\n", "@@ -1,0 +2 @@\n+b\n"), "a\r\nb\r\n", "crlf insertion")


@a.rule("mixed_terminators_kept_per_line")
def _():
    expect(apply_patch("a\nb\r\nc\n", "@@ -1,3 +1,4 @@\n a\n b\n+n\n c\n"), "a\nb\r\nn\nc\n", "first is LF")
    expect(apply_patch("a\r\nb\nc\r\n", "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"), "a\r\nB\r\nc\r\n", "first is CRLF")
    expect(apply_patch("a\nb\r\n", "@@ -2 +2,2 @@\n b\n+c\n"), "a\nb\r\nc\n", "context keeps own")
    expect(apply_patch("x", "@@ -1 +1,2 @@\n-x\n\\ No newline at end of file\n+x\n+y\n"), "x\ny\n", "no terminator at all")
    for _ in range(200):
        old = [R.choice(ALPHABET) for _ in range(R.randint(1, 15))]
        terms = [R.choice(["\n", "\r\n"]) for _ in old]
        o = "".join(t + e for t, e in zip(old, terms))
        k = R.randrange(len(old))
        add = R.choice(ALPHABET)
        d = f"@@ -{k + 1} +{k + 1},2 @@\n {old[k]}\n+{add}\n"
        # nearest earlier/later duplicate of old[k] cannot win: the stated position matches first
        expect(apply_patch(o, d), "".join(t + e for t, e in zip(old[:k + 1], terms)) + add + terms[0]
               + "".join(t + e for t, e in zip(old[k + 1:], terms[k + 1:])), (o, d))


@a.rule("header_forms")
def _():
    expect(apply_patch("a\n", "--- old name with spaces\n+++ new\n@@ -1 +1 @@ def f():\n-a\n+b\n"), "b\n", "headers")
    expect(apply_patch("a\n", "@@ -1,1 +1,1 @@\n-a\n+b"), "b\n", "no final newline in diff")
    expect(apply_patch("a\n\nb\n", "@@ -1,3 +1,3 @@\n a\n\n-b\n+c\n"), "a\n\nc\n", "empty body line is context")
    expect(apply_patch("a\n", "@@ -1 +1 @@\r\n-a\r\n+b\r\n"), "b\n", "crlf diff")
    expect(apply_patch("a\n", "@@ -001,01 +5,1 @@\n-a\n+b\n"), "b\n", "leading zeros, C unused")


BAD_DIFFS = [
    "", "\n", "--- a\n", "--- a\n+++ b\n", "+++ b\n@@ -1 +1 @@\n-a\n+b\n", "--- a\n@@ -1 +1 @@\n-a\n+b\n",
    "diff --git a/f b/f\n@@ -1 +1 @@\n-a\n+b\n", "@@ -1 +1 @@\n-a\n+b\n\n", "@@ -1 +1 @@\n-a\n+b\njunk\n",
    "@@ -1 +1\n-a\n+b\n", "@@ -1 +1 @@@\n-a\n+b\n", "@@  -1 +1 @@\n-a\n+b\n", "@@ -1, +1 @@\n-a\n+b\n",
    "@@ -x +1 @@\n-a\n+b\n", "@@ -1 +1 @@x\n-a\n+b\n", "@@ -１ +1 @@\n-a\n+b\n", "@@ -0 +1 @@\n-a\n+b\n",
    "@@ -1,0 +1,0 @@\n", "@@ -1 +1 @@\n-a\n", "@@ -1 +1 @@\n-a\n+b\n+c\n", "@@ -1,2 +1 @@\n-a\n+b\n",
    "@@ -1 +1 @@\n*a\n+b\n", "@@ -1 +1 @@\n\\ No newline at end of file\n-a\n+b\n",
    "@@ -1 +1 @@\n-a\n\\ x\n\\ y\n+b\n", "@@ -1 +1 @@\n-a\n\\ x\n-b\n+b\n",
    "@@ -1 +1 @@\n-a\n+b\n\\ x\n@@ -3 +3 @@\n-c\n+d\n", "@@ -1,2 +1,2 @@\n-a\n\\ x\n a\n+b\n",
    "@@ -2 +2 @@\n-b\n+B\n@@ -1 +1 @@\n-a\n+A\n", "@@ -1,2 +1,2 @@\n-a\n-b\n+A\n+B\n@@ -2 +2 @@\n-b\n+C\n",
]


@a.error("malformed_diffs_listed")
def _():
    for d in BAD_DIFFS:
        raises(lambda: apply_patch("a\nb\nc\n", d), ValueError, repr(d))


@a.error("hunk_does_not_match")
def _():
    for old, d in [("a\n", "@@ -1 +1 @@\n-a \n+b\n"), ("a\n", "@@ -1 +1 @@\n-A\n+b\n"), ("", "@@ -1 +1 @@\n-a\n+b\n"),
                   ("a\nb\n", "@@ -1,3 +1,3 @@\n a\n b\n-c\n+d\n"), ("a\r\n", "@@ -1 +1 @@\n-a\r\r\n+b\n"),
                   ("b\na\n", "@@ -2 +2 @@\n-a\n+A\n@@ -2 +2 @@\n-b\n+B\n")]:
        raises(lambda: apply_patch(old, d), ValueError, (old, d))


@a.error("fuzzed_corrupt_diffs")
def _():
    for _ in range(600):
        old, new = pair("\n", 30)
        d = make_diff(old, new, R.randint(0, 3), header=False, short_counts=False)
        lines = d.split("\n")[:-1]
        heads = [i for i, x in enumerate(lines) if x.startswith("@@")]
        how = R.randrange(5)
        if how == 0:  # wrong count
            i = R.choice(heads)
            body = lines[i].split(" ")
            which = R.choice([1, 2])
            start, count = body[which].split(",")
            count = int(count) + R.choice([-1, 1])
            if count < 0:
                continue
            body[which] = f"{start},{count}"
            lines[i] = " ".join(body)
        elif how == 1:  # junk line where a header or body line is expected
            lines.insert(R.randint(1, len(lines)), R.choice(["junk", "*x", "diff --git a b", "@@ broken @@"]))
        elif how == 2:  # an old-side line that is in no position of the original
            olds = [i for i, x in enumerate(lines) if x[:1] in " -"]
            if not olds:
                continue
            i = R.choice(olds)
            lines[i] += "\x07never"
        elif how == 3:  # hunks swapped
            if len(heads) < 2:
                continue
            ends = heads[1:] + [len(lines)]
            chunks = [lines[s:e] for s, e in zip(heads, ends)]
            if any(x.startswith("\\") for x in chunks[0]):
                continue
            j = R.randrange(len(chunks) - 1)
            chunks[j], chunks[j + 1] = chunks[j + 1], chunks[j]
            lines = [x for c in chunks for x in c]
        else:  # truncated body
            if len(lines) < 2 or lines[-1].startswith("\\"):
                continue
            lines = lines[:-1]
        bad = "\n".join(lines) + "\n"
        raises(lambda: apply_patch(old, bad), ValueError, (old, bad))


@a.robust("20000_lines_300_hunks")
def _():
    timed_call(
        "from patch_apply import apply_patch\n"
        "old = ''.join(f'line {i}\\n' for i in range(20000))\n"
        "new = ''.join((f'changed {i}\\n' if i % 67 == 5 else f'line {i}\\n') for i in range(20000))\n"
        "d = ''.join(f'@@ -{i},3 +{i},3 @@\\n line {i-1}\\n-line {i}\\n+changed {i}\\n line {i+1}\\n'\n"
        "            for i in range(20000) if i % 67 == 5)\n"
        "assert apply_patch(old, d) == new\n", timeout=20)


@a.robust("failed_search_over_20000_lines")
def _():
    timed_call(
        "from patch_apply import apply_patch\n"
        "old = 'x\\n' * 20000\n"
        "d = '@@ -10000,31 +10000,31 @@\\n' + ' x\\n' * 30 + '-y\\n+z\\n'\n"
        "try:\n    apply_patch(old, d)\nexcept ValueError:\n    pass\nelse:\n    raise SystemExit('no error')\n", timeout=20)


@a.robust("far_offset_in_long_file")
def _():
    timed_call(
        "from patch_apply import apply_patch\n"
        "old = ''.join(f'{i}\\n' for i in range(50000))\n"
        "assert apply_patch(old, '@@ -1,2 +1,2 @@\\n 49998\\n-49999\\n+end\\n').endswith('49998\\nend\\n')\n",
        timeout=20)


@a.robust("huge_stated_position")
def _():
    timed_call("from patch_apply import apply_patch\n"
               "assert apply_patch('a\\nb\\n', '@@ -99999999999999999999 +1 @@\\n-b\\n+c\\n') == 'a\\nc\\n'\n",
               timeout=10)


a.finish()
