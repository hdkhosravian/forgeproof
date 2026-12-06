"""Audit for wrap_text (wrap.py). Oracle: line-by-line paragraph split and a greedy packer written from the docstring."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from wrap import wrap_text  # noqa: E402

a = Audit()
R = a.rng
WS = " \t\n"


def words_of(text):
    out, cur = [], ""
    for ch in text:
        if ch in WS:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    return out + ([cur] if cur else [])


def oracle(text, width):
    paras, cur = [], []
    for line in text.split("\n"):
        if line.strip(" \t") == "":
            paras.append(cur)
            cur = []
        else:
            cur.append(line)
    paras.append(cur)
    out = []
    for lines in paras:
        words = words_of(" ".join(lines))
        if not words:
            continue
        packed = [words[0]]
        for w in words[1:]:
            if len(packed[-1]) + 1 + len(w) <= width:
                packed[-1] += " " + w
            else:
                packed.append(w)
        out.append("\n".join(packed))
    return "\n\n".join(out)


def random_text(word_chars, seps, n):
    parts = []
    for _ in range(n):
        parts.append("".join(R.choice(word_chars) for _ in range(R.randint(1, 9))))
        parts.append(R.choice(seps))
    return R.choice(["", " ", "\n", "\t "]) + "".join(parts)


@a.rule("greedy_fill_single_paragraph")
def _():
    for _ in range(2000):
        text = random_text("abcdefghij", [" ", " ", "  ", "\t", "\n", " \t "], R.randint(0, 20))
        width = R.randint(1, 25)
        expect(wrap_text(text, width), oracle(text, width), (text, width))


@a.rule("line_width_and_long_words")
def _():
    for _ in range(800):
        text = random_text("abcdefghijklmnop", [" ", "\n"], R.randint(1, 15))
        width = R.randint(1, 12)
        out = wrap_text(text, width)
        for line in out.split("\n"):
            if len(line) > width and " " in line:
                raise AssertionError(f"line {line!r} longer than {width} holds more than one word: {text!r}")
        expect(out, oracle(text, width), (text, width))
    expect(wrap_text("abcdefghij ab", 4), "abcdefghij\nab", "long word on its own line")
    expect(wrap_text("ab abcdefghij", 4), "ab\nabcdefghij", "long word after a short one")


@a.rule("blank_lines_separate_paragraphs")
def _():
    for text, width, want in [("a b\n\nc d", 10, "a b\n\nc d"), ("a\n \t \nb", 10, "a\n\nb"), ("a\n\n\n\nb", 10, "a\n\nb"),
                              ("a\nb", 10, "a b"), ("a b c\n\nd", 3, "a b\nc\n\nd"), ("\n\n a \n\n", 5, "a")]:
        expect(wrap_text(text, width), want, (text, width))
    for _ in range(1500):
        text = random_text("abcdefg", [" ", "\n", "\n\n", "\n \n", "\n\t\n\n", " \n  \n "], R.randint(0, 20))
        width = R.randint(1, 20)
        expect(wrap_text(text, width), oracle(text, width), (text, width))


@a.rule("no_outer_whitespace_or_trailing_newline")
def _():
    for _ in range(800):
        text = random_text("xyz", [" ", "\n", "\n\n", "\t"], R.randint(1, 10)) + R.choice(["\n", "\n\n", " ", "\t\n"])
        out = wrap_text(text, R.randint(1, 10))
        if out != out.strip(" \t\n"):
            raise AssertionError(f"outer whitespace in {out!r} for {text!r}")


@a.rule("empty_or_whitespace_only_gives_empty")
def _():
    for text in ["", " ", "\t", "\n", "\n\n\n", " \t\n \n\t "]:
        expect(wrap_text(text, 5), "", repr(text))


@a.rule("only_space_tab_newline_are_whitespace")
def _():
    others = [" ", "\f", "\v", "\r", " ", "　", "\x1c", "\x85", " "]
    for o in others:
        expect(wrap_text(f"a{o}b c", 10), f"a{o}b c", repr(o))
        expect(wrap_text(f"a{o}b c", 3), f"a{o}b\nc", repr(o))
    for _ in range(1500):
        text = random_text(["a", "b", "é", "日"] + others, [" ", "\n", "\t", "\n\n"], R.randint(0, 15))
        width = R.randint(1, 15)
        expect(wrap_text(text, width), oracle(text, width), (text, width))


@a.error("width_below_one_raises")
def _():
    for width in (0, -1, -100):
        for text in ("a b", "", "  "):
            raises(lambda: wrap_text(text, width), ValueError, repr((text, width)))
    for _ in range(200):
        width = R.randint(-10**6, 0)
        raises(lambda: wrap_text(random_text("ab", [" ", "\n"], R.randint(0, 5)), width), ValueError, f"width={width}")


@a.robust("wrap_1mb_text")
def _():
    timed_call("import random\nfrom wrap import wrap_text\nr = random.Random(5)\n"
               "text = ''.join(''.join(r.choice('abcdef') for _ in range(r.randint(1, 10))) + r.choice([' ', ' ', '\\n', '\\n\\n'])"
               " for _ in range(150000))\nout = wrap_text(text, 72)\n"
               "assert out and all(len(l) <= 72 for l in out.split('\\n'))", timeout=10)


a.finish()
