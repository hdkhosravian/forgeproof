"""Audit for parse_csv_line (csvline.py). Oracle: the docstring's grammar as a regex plus round-trip encoding."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from csvline import parse_csv_line  # noqa: E402

a = Audit()
R = a.rng
QUOTED = re.compile(r'"((?:[^"]|"")*)"', re.S)
PLAIN = re.compile(r'[^",]*', re.S)
LINE = re.compile(r'(?:"(?:[^"]|"")*"|[^",]*)(?:,(?:"(?:[^"]|"")*"|[^",]*))*', re.S)
ALPHABET = ["a", "b", " ", ",", '"', "é", "\t", "x", "'", ";", "日"]


def oracle(line):
    """Decode a line that LINE fully matches."""
    fields, pos = [], 0
    while True:
        m = QUOTED.match(line, pos)
        if m:
            fields.append(m.group(1).replace('""', '"'))
        else:
            m = PLAIN.match(line, pos)
            fields.append(m.group(0))
        pos = m.end()
        if pos == len(line):
            return fields
        assert line[pos] == ","
        pos += 1


def encode(fields, always_quote=False):
    out = []
    for f in fields:
        if always_quote or '"' in f or "," in f or (not f and R.random() < 0.3) or R.random() < 0.2:
            out.append('"' + f.replace('"', '""') + '"')
        else:
            out.append(f)
    return ",".join(out)


def random_field(n):
    return "".join(R.choice(ALPHABET) for _ in range(R.randint(0, n)))


@a.rule("round_trip_quoted_and_plain_fields")
def _():
    for _ in range(3000):
        fields = [random_field(6) for _ in range(R.randint(1, 6))]
        line = encode(fields)
        expect(parse_csv_line(line), fields, repr(line))


@a.rule("commas_and_doubled_quotes_inside_quotes")
def _():
    for line, want in [('"a,b",c', ["a,b", "c"]), ('"he said ""hi"""', ['he said "hi"']), ('""', [""]),
                       ('""""', ['"']), ('a,"",b', ["a", "", "b"]), ('",",","', [",", ","]), ('"a""b",""""""', ['a"b', '""'])]:
        expect(parse_csv_line(line), want, repr(line))


@a.rule("empty_line_and_trailing_comma")
def _():
    expect(parse_csv_line(""), [""], "empty line")
    for line, want in [("a,", ["a", ""]), (",", ["", ""]), (",,", ["", "", ""]), ('"a",', ["a", ""]), ("a,b,", ["a", "b", ""])]:
        expect(parse_csv_line(line), want, repr(line))


@a.rule("plain_fields_kept_verbatim")
def _():
    for line, want in [(" a , b ", [" a ", " b "]), ("a\tb,é", ["a\tb", "é"]), ("x'y", ["x'y"]), ("a;b", ["a;b"])]:
        expect(parse_csv_line(line), want, repr(line))


@a.rule("fuzzed_valid_lines_match_grammar")
def _():
    for _ in range(4000):
        line = "".join(R.choice(ALPHABET) for _ in range(R.randint(0, 12)))
        if LINE.fullmatch(line):
            expect(parse_csv_line(line), oracle(line), repr(line))


BAD_FIXED = ['"abc', '"', 'a,"b', '"a""', '"a"b', '"a" ,b', '"a"x', 'a"b', 'ab"', 'a,b"c', ' "a"', 'a,"b"c,d',
             '"a,b', '""a', 'x,"y"""z']


@a.error("rejects_listed_invalid_lines")
def _():
    for line in BAD_FIXED:
        raises(lambda: parse_csv_line(line), ValueError, repr(line))


@a.error("rejects_fuzzed_invalid_lines")
def _():
    seen = 0
    while seen < 1500:
        line = "".join(R.choice(ALPHABET) for _ in range(R.randint(1, 12)))
        if not LINE.fullmatch(line):
            seen += 1
            raises(lambda: parse_csv_line(line), ValueError, repr(line))


@a.robust("line_with_1mb_and_20000_fields")
def _():
    timed_call("from csvline import parse_csv_line\n"
               "line = ','.join(['\"a,\"\"b\"\"\"', 'plain'] * 10000) + ',\"' + 'x' * 1000000 + '\"'\n"
               "out = parse_csv_line(line)\nassert len(out) == 20001 and out[0] == 'a,\"b\"' and len(out[-1]) == 1000000",
               timeout=10)


a.finish()
