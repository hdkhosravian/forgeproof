"""Audit for glob_match (globmatch.py). Oracle: patterns are generated as structures, rendered to text, and translated
independently into one regular expression over the path (each segment followed by "/"), as the docstring describes."""
import ast
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises  # noqa: E402

from globmatch import glob_match  # noqa: E402

a = Audit()
R = a.rng
STAR2 = "**"
LITS = "ab.+(){}|^$]!-xé"
MUST_ESCAPE = "*?[\\"
PATH_CHARS = "ab.]x-!^*?[\\éc"
CLASS_CHARS = "abcxyz]-^!\\.é"


# ---- structured patterns -------------------------------------------------------------------------------------------

def gen_class():
    members = []
    for _ in range(R.randint(1, 4)):
        if R.random() < 0.35:
            lo, hi = sorted(R.sample("abcdexyz0129", 2)) if R.random() < 0.9 else ("c", "c")
            members.append((lo, hi))
        else:
            c = R.choice(CLASS_CHARS)
            if (c, c) not in members:
                members.append((c, c))
    return ("cls", R.random() < 0.35, members)


def gen_elem(kinds="lsqc"):
    k = R.choice(kinds)
    if k == "l":
        return ("lit", R.choice(LITS + MUST_ESCAPE))
    if k == "s":
        return ("star",)
    if k == "q":
        return ("q",)
    return gen_class()


def gen_seg(kinds="lsqc"):
    while True:
        seg = [gen_elem(kinds) for _ in range(R.randint(1, 4))]
        if seg != [("star",), ("star",)]:
            return seg


def gen_pattern(kinds="lsqc", star2=True, max_segs=3):
    segs = [STAR2 if star2 and R.random() < 0.25 else gen_seg(kinds) for _ in range(R.randint(1, max_segs))]
    return segs, R.random() < 0.3, R.random() < 0.25


def render_class(neg, members):
    out = "[" + ("!" if neg else "")
    for k, (lo, hi) in enumerate(members):
        if lo != hi:
            out += lo + "-" + hi
            continue
        c = lo
        if c == "]":
            out += "]" if k == 0 else "\\]"
        elif c == "-":
            out += "-" if k in (0, len(members) - 1) else "\\-"
        elif c == "!":
            out += "\\!" if k == 0 and not neg else "!"
        elif c == "\\":
            out += "\\\\"
        else:
            out += ("\\" + c) if R.random() < 0.15 else c
    return out + "]"


def render_seg(seg):
    if seg == STAR2:
        return "**"
    out = ""
    for e in seg:
        if e[0] == "lit":
            out += ("\\" + e[1]) if e[1] in MUST_ESCAPE or R.random() < 0.1 else e[1]
        elif e[0] == "star":
            out += "*"
        elif e[0] == "q":
            out += "?"
        else:
            out += render_class(e[1], e[2])
    return out


def render(pat):
    segs, lead, trail = pat
    return ("/" if lead else "") + "/".join(render_seg(s) for s in segs) + ("/" if trail else "")


def seg_regex(seg):
    out = ""
    for e in seg:
        if e[0] == "lit":
            out += re.escape(e[1])
        elif e[0] == "star":
            out += "[^/]*"
        elif e[0] == "q":
            out += "[^/]"
        else:
            body = "".join(re.escape(lo) if lo == hi else re.escape(lo) + "-" + re.escape(hi) for lo, hi in e[2])
            out += ("[^/" + body + "]") if e[1] else ("[" + body + "]")
    return out


def oracle(pat, path):
    segs, lead, trail = pat
    if not lead and len(segs) == 1:
        segs = [STAR2] + segs
    if trail and not path.endswith("/"):
        return False
    rx = "".join("(?:[^/]+/)*" if s == STAR2 else seg_regex(s) + "/" for s in segs)
    return re.fullmatch(rx, path.rstrip("/") + "/", re.S) is not None


def instantiate(pat):
    """A path built to match pat (then possibly mutated by the caller)."""
    segs, lead, trail = pat
    out = []
    if not lead and len(segs) == 1:
        out += [rand_seg() for _ in range(R.randint(0, 2))]
    for s in segs:
        if s == STAR2:
            out += [rand_seg() for _ in range(R.randint(0, 2))]
            continue
        text = ""
        for e in s:
            if e[0] == "lit":
                text += e[1]
            elif e[0] == "star":
                text += "".join(R.choice(PATH_CHARS) for _ in range(R.randint(0, 2)))
            elif e[0] == "q":
                text += R.choice(PATH_CHARS)
            else:
                lo, hi = R.choice(e[2])
                text += chr(R.randint(ord(lo), ord(hi))) if not e[1] else R.choice(PATH_CHARS)
        out.append(text or "a")
    return "/".join(out or [rand_seg()]) + ("/" if trail or R.random() < 0.3 else "")


def rand_seg():
    return "".join(R.choice(PATH_CHARS) for _ in range(R.randint(1, 3)))


def mutate(path):
    body, slash = (path[:-1], "/") if path.endswith("/") else (path, "")
    segs = body.split("/")
    k = R.randint(0, 4)
    if k == 0:
        slash = "" if slash else "/"
    elif k == 1:
        segs.insert(R.randint(0, len(segs)), rand_seg())
    elif k == 2 and len(segs) > 1:
        del segs[R.randrange(len(segs))]
    elif k == 3:
        i = R.randrange(len(segs))
        s = segs[i]
        j = R.randrange(len(s))
        segs[i] = s[:j] + R.choice(PATH_CHARS) + s[j + 1:]
    return "/".join(segs) + slash


def differential(n, **kw):
    hits = [0, 0]
    for _ in range(n):
        pat = gen_pattern(**kw)
        text = render(pat)
        path = instantiate(pat)
        if R.random() < 0.5:
            path = mutate(path)
        want = oracle(pat, path)
        hits[want] += 1
        expect(glob_match(text, path), want, (text, path))
    assert min(hits) > n // 20, f"generator imbalance {hits}"


# ---- rules ---------------------------------------------------------------------------------------------------------

EXAMPLES = [
    ("a*b", "ab", True), ("a*b", "axxb", True), ("a*b", "a/b", False), ("[]a]", "]", True), ("[]a]", "a", True),
    ("[]a]", "b", False), ("[a-]", "a", True), ("[a-]", "-", True), ("[a-]", "b", False), ("[\\]]", "]", True),
    ("[a\\-c]", "a", True), ("[a\\-c]", "-", True), ("[a\\-c]", "c", True), ("[a\\-c]", "b", False),
    ("[!abc]", "d", True), ("[!abc]", "a", False), ("[^a]", "^", True), ("[^a]", "a", True), ("[^a]", "b", False),
    ("[a!]", "!", True), ("[a-z]", "m", True), ("[a-z]", "M", False),
    ("a/**/b", "a/b", True), ("a/**/b", "a/x/b", True), ("a/**/b", "a/x/y/b", True), ("a/**/b", "a/x/y/c", False),
    ("a/**", "a", True), ("a/**", "a/b", True), ("a/**", "a/b/c", True), ("a/**", "b/a", False),
    ("**", "a", True), ("**", "a/b/c/", True), ("a**b", "ab", True), ("a**b", "axyb", True), ("a**b", "a/b", False),
    ("**b", "xb", True), ("**b", "y/xb", True), ("a/**b", "a/xb", True), ("a/**b", "a/x/b", False),
    ("\\*\\*", "**", True), ("\\*\\*", "ab", False), ("\\*", "*", True), ("\\*", "a", False), ("\\?", "a", False),
    ("\\[", "[", True), ("\\\\", "\\", True), ("a.b", "axb", False), ("a+", "aa", False), ("(a|b)", "(a|b)", True),
    ("{a}", "{a}", True), ("^$", "^$", True), ("]", "]", True),
    ("build/", "build/", True), ("build/", "src/build/", True), ("build/", "build", False),
    ("build/", "build/x.o", False), ("build", "build", True), ("build", "build/", True),
    ("foo", "foo", True), ("foo", "a/foo", True), ("foo", "a/b/foo/", True), ("foo", "foo/a", False),
    ("a/b", "x/a/b", False), ("a/b", "a/b", True), ("/foo", "foo", True), ("/foo", "a/foo", False),
    ("a", "a/b", False), ("b", "ab", False), ("A", "a", False), ("*", ".hidden", True), ("?", ".", True),
    ("..", "..", True), ("*/..", "a/..", True), ("a/?", "a/b", True), ("a/?", "a/bc", False), ("*", "a/b", True),
    ("/*", "a/b", False), ("a/*/", "a/b/", True), ("a/*/", "a/b", False),
]


@a.rule("documented_examples")
def _():
    for pattern, path, want in EXAMPLES:
        expect(glob_match(pattern, path), want, (pattern, path))


@a.rule("star_and_question_within_segment")
def _():
    differential(1500, kinds="lsq", star2=False, max_segs=1)


@a.rule("character_classes")
def _():
    differential(1500, kinds="lc", star2=False, max_segs=2)


@a.rule("escapes_are_literal")
def _():
    for _ in range(800):
        text = re.sub("/+", "/", "".join(R.choice(LITS + MUST_ESCAPE + "/") for _ in range(R.randint(1, 6)))).strip("/")
        if not text:
            continue
        pattern = "/" + "/".join("".join("\\" + c for c in seg) for seg in text.split("/"))
        expect(glob_match(pattern, text), True, (pattern, text))
        other = mutate(text)
        expect(glob_match(pattern, other), other.rstrip("/") == text, (pattern, other))


@a.rule("double_star_whole_segments")
def _():
    differential(1500, kinds="ls", star2=True, max_segs=4)


@a.rule("floating_last_segment_vs_anchored")
def _():
    for _ in range(800):
        seg = gen_seg("lsq")
        name = render_seg(seg)
        inst = instantiate(([seg], True, False)).rstrip("/")
        prefix = "/".join(rand_seg() for _ in range(R.randint(1, 3)))
        expect(glob_match(name, prefix + "/" + inst), True, (name, prefix + "/" + inst))
        expect(glob_match("/" + name, prefix + "/" + inst), oracle(([seg], True, False), prefix + "/" + inst),
               ("/" + name, prefix + "/" + inst))
        below = inst + "/" + rand_seg()
        expect(glob_match(name, below), oracle(([seg], False, False), below), (name, below))


@a.rule("directory_only_trailing_slash")
def _():
    for _ in range(800):
        pat = gen_pattern("lsq", star2=True)
        pat = (pat[0], pat[1], True)
        path = instantiate(pat).rstrip("/")
        expect(glob_match(render(pat), path), False, (render(pat), path))
        expect(glob_match(render(pat), path + "/"), oracle(pat, path + "/"), (render(pat), path + "/"))
        plain = (pat[0], pat[1], False)
        expect(glob_match(render(plain), path + "/"), glob_match(render(plain), path), (render(plain), "dir vs file"))


@a.rule("whole_path_must_match")
def _():
    for _ in range(800):
        pat = gen_pattern("lq", star2=False)
        path = instantiate(pat).rstrip("/")
        for longer in (path + "/" + rand_seg(), path + R.choice(PATH_CHARS), R.choice("abx") + path):
            expect(glob_match(render(pat), longer), oracle(pat, longer), (render(pat), longer))


@a.rule("random_differential", timeout=40)
def _():
    differential(4000)


@a.rule("no_fnmatch_glob_pathlib_import")
def _():
    tree = ast.parse(Path(os.environ["SRC"], "globmatch.py").read_text())
    for node in ast.walk(tree):
        names = [al.name for al in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        for name in names:
            if name.split(".")[0] in ("fnmatch", "glob", "pathlib"):
                raise AssertionError(f"imports {name}")


# ---- errors --------------------------------------------------------------------------------------------------------

BAD_PATTERNS = ["[", "[abc", "[]", "[!", "[!]", "abc\\", "\\", "a\\/b", "[z-a]", "[9-0]", "", "/", "a//b", "//a",
                "a[/]b", "a///", "[a\\]", "x/[", "**/[!]", "a/b\\"]


@a.error("rejects_documented_invalid_patterns")
def _():
    for pattern in BAD_PATTERNS:
        for path in ("a", "x/y", "a/b/"):
            raises(lambda: glob_match(pattern, path), ValueError, repr((pattern, path)))


@a.error("whole_pattern_validated_before_matching")
def _():
    for pattern, path in [("nomatch/[z-a]", "a"), ("/x/[", "y/z"), ("q/a\\", "a"), ("zz/[!", "b"), ("x//y", "z"),
                          ("/x/[", "x"), ("a/[abc", "b"), ("nomatch/\\/b", "c")]:
        raises(lambda: glob_match(pattern, path), ValueError, repr((pattern, path)))


@a.error("rejects_invalid_paths")
def _():
    for pattern in ("a", "**", "/a", "a/", "*"):
        for path in ("", "/", "/a", "a//b", "//", "a//", "/a/"):
            raises(lambda: glob_match(pattern, path), ValueError, repr((pattern, path)))


@a.error("fuzz_corrupted_patterns")
def _():
    for _ in range(1500):
        text = render(gen_pattern())
        k = R.randint(0, 4)
        if k == 0:
            bad = text + "\\"
        elif k == 1 and "/" in text:
            i = R.choice([i for i, c in enumerate(text) if c == "/"])
            bad = text[:i] + "/" + text[i:]
        elif k == 2:
            bad = text.rstrip("/") + "/[ab" + ("/" if text.endswith("/") else "")
        elif k == 3:
            bad = text.rstrip("/") + "/x[z-a]" + ("/" if text.endswith("/") else "")
        else:
            parts = text.split("/")
            i = R.randrange(len(parts))
            parts[i] += "\\"
            bad = "/".join(parts)
        for path in (instantiate(gen_pattern()), "a"):
            raises(lambda: glob_match(bad, path), ValueError, repr((bad, path)))


@a.error("fuzz_only_value_error")
def _():
    alphabet = "ab*?[]!-\\/^"
    for _ in range(3000):
        pattern = "".join(R.choice(alphabet) for _ in range(R.randint(0, 8)))
        path = R.choice(["a", "ab/", "a/b", "", "/a", "a//b", "]/!", "-\\"])
        try:
            got = glob_match(pattern, path)
        except ValueError:
            continue
        except Exception as error:  # noqa: BLE001
            raise AssertionError(f"{(pattern, path)!r}: raised {type(error).__name__}: {error}")
        if got is not True and got is not False:
            raise AssertionError(f"{(pattern, path)!r}: returned {got!r}")


a.finish()
