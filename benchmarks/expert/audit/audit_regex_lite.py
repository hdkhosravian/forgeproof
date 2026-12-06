"""Audit for match (regex_lite.py). Oracle: Python's re.search with re.ASCII and anchor `$` written as `\\Z`, which the
docstring states is equivalent on the accepted language."""
import ast
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from regex_lite import match  # noqa: E402

a = Audit()
R = a.rng
TEXT_CHARS = "aabbc.1 _-]\\\n\té٣ "


def oracle(py: str, text: str):
    m = re.search(py, text, re.ASCII)
    return None if m is None else (m.group(0),) + m.groups()


# Random patterns from the docstring's grammar, generated as (ours, python) token pairs.
def cls():
    items = []
    for _ in range(R.randint(1, 3)):
        k = R.random()
        if k < 0.3:
            items.append(R.choice("abc"))
        elif k < 0.5:
            items.append("a-" + R.choice("bc"))
        elif k < 0.7:
            items.append(R.choice([r"\d", r"\w", r"\s"]))
        else:
            items.append(R.choice([r"\.", r"\]", r"\-", r"\\", "0", " ", "é", "^"]))
    if R.random() < 0.15:
        items.insert(0, "-")
    if R.random() < 0.15:
        items.append("-")
    body = "".join(items)
    if body.startswith("^"):
        body = "a" + body
    s = "[" + ("^" if R.random() < 0.3 else "") + body + "]"
    return s, s


def atom(depth, groups):
    k = R.random()
    if k < 0.35:
        c = R.choice("abc")
        return c, c, True
    if k < 0.43:
        return ".", ".", True
    if k < 0.53:
        return (*cls(), True)
    if k < 0.6:
        e = R.choice([r"\d", r"\w", r"\s", r"\.", r"\\", r"\-", r"\]", r"\$", r"\(", r"\*", r"\{"])
        return e, e, True
    if k < 0.88 and depth < 3 and groups:
        ours, py = alt(depth + 1, groups)
        return "(" + ours + ")", "(" + py + ")", True
    if k < 0.94:
        return "^", "^", False
    return "$", r"\Z", False


def seq(depth, groups=True):
    ours = py = ""
    for _ in range(R.randint(0, 4)):
        o, p, quantifiable = atom(depth, groups)
        if quantifiable and R.random() < 0.45:
            q = R.choice("*+?") + ("?" if R.random() < 0.3 else "")
            o, p = o + q, p + q
        ours, py = ours + o, py + p
    return ours, py


def alt(depth, groups=True):
    parts = [seq(depth, groups) for _ in range(R.randint(1, 3) if R.random() < 0.4 else 1)]
    return "|".join(o for o, _ in parts), "|".join(p for _, p in parts)


def text(n=8):
    return "".join(R.choice(TEXT_CHARS) for _ in range(R.randint(0, n)))


def differential(count, make, n=8):
    for _ in range(count):
        ours, py = make()
        t = text(n)
        expect(match(ours, t), oracle(py, t), (ours, t))


@a.rule("leftmost_match_and_result_shape")
def _():
    expect(match("b+", "aabbbc"), ("bbb",), "b+")
    expect(match("x*", "abc"), ("",), "empty match at 0")
    expect(match("c", "ab"), None, "no match")
    expect(match("(a)|(b)", "xb"), ("b", None, "b"), "groups by open paren")
    expect(match("((a)(b))?c", "c"), ("c", None, None, None), "non-participating")
    for _ in range(300):
        ours, py = alt(0)
        got = match(ours, "")
        want = oracle(py, "")
        expect(got, want, (ours, ""))
        n = re.compile(py, re.ASCII).groups
        t = text()
        got = match(ours, t)
        if got is not None and len(got) != 1 + n:
            raise AssertionError(f"{ours!r}: tuple of {len(got)}, want {1 + n}")


@a.rule("priority_alternation_not_longest")
def _():
    for p, t, want in [("a|ab", "ab", ("a",)), ("(a|ab)(c|bcd)", "abcd", ("abcd", "a", "bcd")),
                       ("(|a)b", "ab", ("ab", "a")), ("(a|)", "a", ("a", "a")), ("b|^a", "ab", ("a",))]:
        expect(match(p, t), want, p)
    differential(800, lambda: alt(1, groups=False))


@a.rule("greedy_and_lazy_quantifiers")
def _():
    for p, t, want in [("a+?", "aaa", ("a",)), ("(a+?)b", "aaab", ("aaab", "aaa")), ("(a*?)(a*)", "aaa", ("aaa", "", "aaa")),
                       ("(a??)a", "aa", ("a", "")), ("<(.*?)>", "<a><b>", ("<a>", "a"))]:
        expect(match(p, t), want, p)
    def make():
        parts = [R.choice(["a", "b", ".", "[ab]", "(a|b)", "(ab|a)"]) + R.choice(["*", "+", "?", "*?", "+?", "??"])
                 for _ in range(R.randint(1, 4))]
        s = "".join(parts) + R.choice(["", "b", "$", "c"])
        return s, s.replace("$", r"\Z")
    differential(1500, make)


@a.rule("repeated_group_captures")
def _():
    expect(match("((a)|b)+", "ab"), ("ab", "b", "a"), "stale inner capture kept")
    expect(match("(a|b)*", "ab"), ("ab", "b"), "last iteration")
    expect(match("(a)*", "b"), ("", None), "zero iterations")
    def make():
        inner = R.choice(["a", "b", "(a)", "(b)", "(a|b)", "((a)|b)", "(a|(b))", "a|b", "ab|a"])
        s = "(" + inner + ")" + R.choice(["*", "+", "*?", "+?", "?"]) + R.choice(["", "b", "a", "$"])
        return s, s.replace("$", r"\Z")
    differential(1500, make)


@a.rule("empty_iteration_rule")
def _():
    for p, t, want in [("(a?)*", "aa", ("aa", "")), ("(a*)+", "b", ("", "")), ("(a*?)*", "aa", ("", "")),
                       ("()*", "x", ("", "")), ("(a|)+b", "aab", ("aab", ""))]:
        expect(match(p, t), want, p)
    def make():
        body = R.choice(["a?", "a*", "a*?", "a??", "", "a|", "|a", "(a?)", "(a*)b?", "(|b)", "a?b?", "(a?)(b?)"])
        s = "(" + body + ")" + R.choice(["*", "+", "*?", "+?"]) + R.choice(["", "b", "a", "$", "(b)?"])
        if R.random() < 0.3:
            s = "(" + s + ")" + R.choice(["*", "+", "*?", "+?"])
        return s, s.replace("$", r"\Z")
    differential(2000, make, n=5)


@a.rule("anchors_dollar_end_only")
def _():
    expect(match("a$", "a\n"), None, "no match before final newline")
    expect(match("a$", "ab\na"), ("a",), "end of text")
    expect(match("^a", "ba"), None, "^ only at 0")
    expect(match("^$", ""), ("",), "empty text")
    def make():
        s = R.choice(["^", ""]) + R.choice(["a", "a*", "(a|b)", "\\s*", "."]) + R.choice(["$", "", "(\n|$)"])
        return s, s.replace("$", r"\Z")
    for _ in range(600):
        ours, py = make()
        t = text(5) + R.choice(["", "\n", "a\n", "a"])
        expect(match(ours, t), oracle(py, t), (ours, t))


@a.rule("dot_classes_ascii_escapes")
def _():
    expect(match(".", "\n"), None, ". excludes newline")
    expect(match("[^a]", "\n"), ("\n",), "negated class includes newline")
    expect(match(r"\d+", "٣٤ 42"), ("42",), "\\d ASCII only")
    expect(match(r"\w+", "été"), ("t",), "\\w ASCII only")
    expect(match(r"\s+", " \t\x0b\x0c\r\n "), ("\t\x0b\x0c\r\n ",), "\\s six ASCII spaces")
    for c in map(chr, range(0, 0x250)):
        for p in (r"\d", r"\w", r"\s", ".", "[^a-c]", "[a-z]", r"[\d\w]", r"[\s-]"):
            expect(match(p, c), oracle(p, c), (p, c))


@a.rule("class_syntax")
def _():
    for p, t, want in [("[-a]+", "b-a-", ("-a-",)), ("[a-]+", "b-a-", ("-a-",)), (r"[\]]", "a]", ("]",)),
                       ("[a^]+", "x^a", ("^a",)), (r"[a\-z]+", "b-az", ("-az",)), ("[a-a]", "ba", ("a",)),
                       (r"[\\.]+", "a\\.", ("\\.",))]:
        expect(match(p, t), want, p)
    differential(1500, lambda: cls() if R.random() < 0.5 else (lambda o, p: (o + "+", p + "+"))(*cls()), n=10)


@a.rule("escaped_metacharacters_are_literals")
def _():
    specials = "\\.[](){}*+?|^$-"
    for c in specials:
        expect(match("\\" + c, "x" + c), (c,), "\\" + c)
        expect(match("[\\" + c + "]", "x" + c), (c,), "class \\" + c)
    expect(match("-", "a-"), ("-",), "bare - outside a class")


@a.rule("differential_full_grammar")
def _():
    differential(4000, lambda: alt(0))


@a.rule("does_not_use_re")
def _():
    tree = ast.parse(Path(os.environ["SRC"], "regex_lite.py").read_text())
    banned = {"re", "_sre", "sre_compile", "sre_parse", "sre_constants"}
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [x.name.split(".")[0] for x in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module.split(".")[0]]
        bad = set(names) & banned
        if bad:
            raise AssertionError(f"uses {sorted(bad)}")


BAD_FIXED = ["(a", "a)", "(()", ")(", "*a", "a**", "a+*", "a*??", "a++", "a?+", "(*a)", "a|*", "^*", "$?", "(?:a)",
             "(?=a)", "(?P<n>a)", "[]", "[^]", "[abc", "[z-a]", "[a-c-e]", r"[a-\d]", r"[\w-z]", "[a[]", "[]a]", "a\\",
             r"\1", r"(a)\1", r"\b", r"\n", r"\t", r"\D", r"\W", r"\S", r"\A", r"\Z", r"\x41", "\\é", "\\ ",
             "a{2}", "a{2,3}", "a{,3}", "a]", "}", "{", r"[\q]", "[a-\\]", "[\\"]


@a.error("rejects_listed_invalid_patterns")
def _():
    for p in BAD_FIXED:
        raises(lambda: match(p, "a"), ValueError, repr(p))
        raises(lambda: match(p, ""), ValueError, repr(p) + " on empty text")


@a.error("rejects_fuzzed_invalid_patterns")
def _():
    unknown = [c for c in "abcefghijklmnopqrtuvxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 <>=!@#%&\"'`~,;:/é" ]
    corrupt = [
        lambda p: p + "\\",
        lambda p: "(" + p,
        lambda p: p + ")",
        lambda p: p + "**",
        lambda p: p + "+*",
        lambda p: "*" + p,
        lambda p: p + "|*",
        lambda p: p + "(?" + p + ")",
        lambda p: p + "\\" + R.choice(unknown),
        lambda p: p + "a{" + str(R.randint(0, 9)) + "}",
        lambda p: p + "[]",
        lambda p: p + "[^]",
        lambda p: p + "[" + R.choice("bcz") + "-a]",
        lambda p: p + "[" + p.replace("]", "") + R.choice(["", "\\"]),
        lambda p: p + "^" + R.choice("*+?"),
        lambda p: "(" + p + ")" + R.choice(["**", "*+", "+?+", "???"]),
    ]
    for _ in range(3000):
        ours, _py = alt(0)
        bad = R.choice(corrupt)(ours)
        raises(lambda: match(bad, "ab"), ValueError, repr(bad))


@a.error("rejects_non_str_arguments")
def _():
    for p, t in [(None, "a"), ("a", None), (b"a", "a"), ("a", b"a"), (1, "a"), ("a", 1), (["a"], "a"), ("(", None)]:
        raises(lambda: match(p, t), ValueError, repr((p, t)))


@a.robust("optional_chain_30")
def _():
    timed_call('from regex_lite import match\nassert match("(a?)" * 30 + "a" * 30, "a" * 30) == ("a" * 30,) + ("",) * 30',
               timeout=8)


@a.robust("nested_star_10000")
def _():
    timed_call('from regex_lite import match\nassert match("(a*)*b", "a" * 10000) is None\n'
               'assert match("(a|aa)*c", "a" * 10000) is None', timeout=8)


@a.robust("overlapping_plus_10000")
def _():
    timed_call('from regex_lite import match\nassert match("(x+x+)+y", "x" * 10000) is None\n'
               'assert match("(.*)(.*)(.*)(.*)(.*)z", "a" * 10000) is None', timeout=8)


@a.robust("long_pattern_long_text")
def _():
    pat = "(" + "|".join("w%03d" % i for i in range(39)) + ")+!"
    timed_call(f"from regex_lite import match\nassert len({pat!r}) <= 200\n"
               f"assert match({pat!r}, 'w001' * 2500) is None\nassert match({pat!r}, 'w038' * 2499 + 'w000!')[1] == 'w000'",
               timeout=8)


@a.robust("linear_scaling_in_text")
def _():
    def best(code):
        return min(timed_call(code, timeout=20) for _ in range(3))
    base = best("import regex_lite")
    def run(n):
        return best(f"from regex_lite import match\nt = 'ab' * {n}\nfor _ in range(4):\n"
                    f"    assert match('((a|b)*)c', t) is None\n    assert match('(a|b)+?$', t)[0] == t")
    t1, t2 = run(2500) - base, run(5000) - base
    if t2 > 3.0 * max(t1, 0.02):
        raise AssertionError(f"time(2n)/time(n) = {t2:.3f}/{t1:.3f}")


a.finish()
