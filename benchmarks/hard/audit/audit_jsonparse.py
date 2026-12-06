"""Audit for parse_json (jsonparse.py). Oracle: random documents generated together with their expected Python value
(numbers via int()/float() of the generated literal, strings from the generated characters), rendered with random
escapes and whitespace. The json module is not used: its grammar differs (NaN, lone surrogates, no depth limit)."""
import ast
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from jsonparse import parse_json  # noqa: E402

a = Audit()
R = a.rng
WS = " \t\n\r"
SHORT = {'"': '"', "\\": "\\", "/": "/", "\b": "b", "\f": "f", "\n": "n", "\r": "r", "\t": "t"}
CHARS = (list("abcxyz019 /'") + ['"', "\\", "\x7f", "\u00e9", "\u2028", "\U0001f600", "\U00010000", "\U0010ffff",
         "\ud7ff", "\ue000", "\uffff", "\u0661"] + [chr(c) for c in (0, 1, 8, 9, 10, 12, 13, 31)])


def same(got, want):
    """Deep equality that also requires identical types and dict key order."""
    if type(got) is not type(want):
        return False
    if isinstance(want, dict):
        return list(got) == list(want) and all(same(got[k], want[k]) for k in want)
    if isinstance(want, list):
        return len(got) == len(want) and all(same(x, y) for x, y in zip(got, want))
    return got == want


def check(text, want):
    got = parse_json(text)
    if not same(got, want):
        raise AssertionError(f"parse_json({text[:200]!r}): got {repr(got)[:200]}, want {repr(want)[:200]}")


def ws():
    return "".join(R.choice(WS) for _ in range(R.choice([0, 0, 0, 1, 2])))


def hex4(cp):
    return "\\u" + "".join(c.upper() if R.random() < 0.5 else c for c in f"{cp:04x}")


def gen_number():
    text = "-" * (R.random() < 0.3)
    text += "0" if R.random() < 0.2 else R.choice("123456789") + "".join(R.choice("0123456789") for _ in range(R.choice([0, 1, 3, 25])))
    floaty = False
    if R.random() < 0.35:
        text += "." + "".join(R.choice("0123456789") for _ in range(R.randint(1, 6)))
        floaty = True
    if R.random() < 0.25:
        text += R.choice("eE") + R.choice(["", "+", "-"]) + "".join(R.choice("0123456789") for _ in range(R.randint(1, 3)))
        floaty = True
    return text, (float(text) if floaty else int(text))


def gen_string():
    chars = [R.choice(CHARS) for _ in range(R.randint(0, 8))]
    out = '"'
    for c in chars:
        must = c in '"\\' or c < " "
        if not must and R.random() < 0.7:
            out += c
        elif c in SHORT and R.random() < 0.6:
            out += "\\" + SHORT[c]
        elif ord(c) > 0xFFFF:
            v = ord(c) - 0x10000
            out += hex4(0xD800 + (v >> 10)) + hex4(0xDC00 + (v & 0x3FF))
        else:
            out += hex4(ord(c))
    return out + '"', "".join(chars)


def gen_value(d):
    k = R.random()
    if d == 0 or k < 0.45:
        r = R.random()
        if r < 0.4:
            return gen_number()
        if r < 0.8:
            return gen_string()
        return R.choice([("true", True), ("false", False), ("null", None)])
    if k < 0.72:
        items = [gen_value(d - 1) for _ in range(R.randint(0, 4))]
        body = ",".join(ws() + t + ws() for t, _ in items) if items else ws()
        return "[" + body + "]", [v for _, v in items]
    members, want = [], {}
    keys = [gen_string() for _ in range(R.randint(0, 4))]
    if keys and R.random() < 0.3:
        keys.append(R.choice(keys))  # duplicate key
    for kt, kv in keys:
        vt, vv = gen_value(d - 1)
        members.append(ws() + kt + ws() + ":" + ws() + vt + ws())
        want[kv] = vv
    return "{" + (",".join(members) if members else ws()) + "}", want


@a.rule("literals_and_top_level_scalars")
def _():
    for text, want in [("true", True), ("false", False), ("null", None), ("7", 7), ('"x"', "x"), (" \t\n\r1 \r\n", 1),
                       ("-0", 0), ("-0.0", -0.0), ("1.0", 1.0), ("1e2", 100.0), ("2E-1", 0.2), ("0e0", 0.0),
                       ("-12.5e+3", -12500.0), ("[]", []), ("{}", {}), ("[ ]", []), ("[1, [2], {}]", [1, [2], {}])]:
        check(text, want)


@a.rule("numbers_int_or_float_exactly")
def _():
    for _ in range(3000):
        text, want = gen_number()
        check(ws() + text + ws(), want)
    check("1" + "0" * 400, 10 ** 400)
    check("-" + "9" * 300, -int("9" * 300))


@a.rule("strings_escapes_and_surrogates")
def _():
    for text, want in [('"\\u00e9"', "\u00e9"), ('"\\u0000"', "\0"), ('"\\ud83d\\ude00"', "\U0001f600"),
                       ('"\\/\\b\\f\\n\\r\\t\\"\\\\"', "/\b\f\n\r\t\"\\"), ('"\\uABcd"', "\uabcd"), ('"\x7f\u2028"', "\x7f\u2028")]:
        check(text, want)
    for _ in range(3000):
        text, want = gen_string()
        check(text, want)


@a.rule("arrays_objects_random_documents", timeout=40)
def _():
    for _ in range(2500):
        text, want = gen_value(R.randint(1, 5))
        check(ws() + text + ws(), want)


@a.rule("duplicate_keys_last_value_first_position")
def _():
    check('{"a":1,"b":2,"a":3}', {"a": 3, "b": 2})
    check('{"a":1,"\\u0061":2}', {"a": 2})
    for _ in range(500):
        keys = [R.choice("abcd") for _ in range(R.randint(1, 8))]
        want = {}
        for i, k in enumerate(keys):
            want[k] = i
        text = "{" + ",".join(f'"{k if R.random() < 0.5 else hex4(ord(k))}" : {i}' for i, k in enumerate(keys)) + "}"
        check(text, want)


def _nest_list(n, inner):
    for _ in range(n):
        inner = [inner]
    return inner


def _mixed(n):
    inner_t, inner_v = "0", 0
    for is_obj in [R.random() < 0.5 for _ in range(n)]:
        if is_obj:
            inner_t, inner_v = '{"k":' + inner_t + "}", {"k": inner_v}
        else:
            inner_t, inner_v = "[" + inner_t + "]", [inner_v]
    return inner_t, inner_v


@a.rule("depth_200_accepted_flat_any_size")
def _():
    check("[" * 200 + "]" * 200, _nest_list(199, []))
    want = 1
    for _ in range(200):
        want = {"a": want}
    check('{"a":' * 200 + "1" + "}" * 200, want)
    text, want = _mixed(200)
    check(text, want)
    check("[" + ",".join(["[]"] * 1000) + "]", [[] for _ in range(1000)])
    check("[" * 198 + "[1,2,{}]" + "]" * 198, _nest_list(198, [1, 2, {}]))


@a.rule("no_forbidden_imports_or_names")
def _():
    tree = ast.parse(Path(os.environ["SRC"], "jsonparse.py").read_text())
    bad_mod = {"json", "_json", "simplejson", "ujson", "orjson", "ast", "importlib"}
    for node in ast.walk(tree):
        mods = [x.name for x in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        for m in mods:
            if m.split(".")[0] in bad_mod:
                raise AssertionError(f"imports {m}")
        if isinstance(node, ast.Name) and node.id in ("eval", "exec", "__import__"):
            raise AssertionError(f"uses {node.id}")


BAD = ["", " ", "\t\n\r ", "tr ue", "- 1", "1 .5", "1e 5", "True", "NULL", "nul", "NaN", "Infinity", "-Infinity", "01",
       "-01", "00", "+1", ".5", "1.", "-", "-.5", "1e", "1e+", "1.e2", "0x1F", "1_000", "--1", "1.5.2", "\u0663",
       "\uff11", "1\u0663", "1.\u0663", "1x", "12a", "1 2", "[1 2]", '"a\tb"', '"\x00"', '{"a\nb":1}', '"\x1f"',
       '"\\x"', '"\\a"', '"\\\'"', '"\\U0041"', '"\\u12"', '"\\u12', '"abc\\', '"\\', '"\\u+041"', '"\\u0_41"',
       '"\\u 041"', '"\\u\uff10041"', '"\\u00g1"', '"\\ud83d"', '"\\ud83d\\u0041"', '"\\ud83dx"', '"\\ud83d\\n"',
       '"\\ude00"', '"\\ude00\\ud83d"', '"\\ud83d\\ud83d"', '"abc', '"', "[1,]", "[,1]", "[1,,2]", "[1", "[", "]",
       "{a:1}", "{'a':1}", "{1:1}", '{"a" 1}', '{"a":}', '{"a":1,}', '{,"a":1}', '{"a":1', "{", "}", '{"a"}',
       '{"a":1 "b":2}', "{} x", "[]]", "null,", "true false", '"a""b"', "1\x00", "\ufeff1", "\x0c1", "1\x0b",
       "\u00a01", "\u20031", "[1\u00a0]", "[1\x0c]", "'a'", "[true,]", "nulll", "truefalse", "[1]x", "{}{}"]


@a.error("rejects_documented_invalid_texts")
def _():
    for text in BAD:
        raises(lambda: parse_json(text), ValueError, repr(text))


@a.error("depth_201_and_absurd_depth_value_error")
def _():
    for text in ["[" * 201 + "]" * 201, '{"a":' * 201 + "1" + "}" * 201, _mixed(201)[0], "[" * 100000,
                 "[" * 100000 + "]" * 100000, '{"a":' * 100000, '{"a":[' * 50000 + "1" + "]}" * 50000,
                 "[" * 300 + "1" + "]" * 300]:
        raises(lambda: parse_json(text), ValueError, repr(text[:30]) + f"... len {len(text)}")


@a.error("fuzz_control_character_inserted")
def _():
    for _ in range(1500):
        text, _v = gen_value(R.randint(0, 4))
        pos = R.randint(0, len(text))
        bad = text[:pos] + R.choice(["\x00", "\x01", "\x0b", "\x0c", "\x1f", "\x08"]) + text[pos:]
        raises(lambda: parse_json(bad), ValueError, repr(bad[:200]))


@a.error("fuzz_truncated_documents")
def _():
    n = 0
    while n < 1500:
        text, _v = gen_value(R.randint(1, 4))
        if text[0] not in '[{"':
            continue
        n += 1
        cut = text[:R.randint(0, len(text) - 1)]
        raises(lambda: parse_json(cut), ValueError, repr(cut[:200]))


@a.error("fuzz_only_value_error")
def _():
    alphabet = list('[]{}:,"\\-+.0123456789eEtrufalsn \tu\x00\u00a0') + ["\\u", "\\ud83d", "true", "null"]
    for _ in range(4000):
        text = "".join(R.choice(alphabet) for _ in range(R.randint(0, 12)))
        try:
            parse_json(text)
        except ValueError:
            continue
        except Exception as error:  # noqa: BLE001
            raise AssertionError(f"{text!r}: raised {type(error).__name__}: {error}")


@a.robust("long_inputs_fresh_process")
def _():
    timed_call("from jsonparse import parse_json\n"
               "assert parse_json('[' + ','.join(['1.5e3', '\"ab\\\\u00e9\"', 'null'] * 100000) + ']')[-2] == 'ab\\u00e9'\n"
               "assert len(parse_json('\"' + 'x' * 2000000 + '\"')) == 2000000\n"
               "assert parse_json('{' + ','.join('\"k%d\":%d' % (i, i) for i in range(100000)) + '}')['k99999'] == 99999\n",
               timeout=10)


@a.robust("absurd_depth_fresh_process")
def _():
    timed_call("from jsonparse import parse_json\n"
               "for t in ['[' * 1000000, '{\"a\":' * 300000, '[' * 500000 + ']' * 500000]:\n"
               "    try:\n        parse_json(t)\n    except ValueError:\n        pass\n"
               "    else:\n        raise SystemExit('accepted')\n", timeout=10)


a.finish()
