import ast, itertools, json, os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
import jsonparse
from jsonparse import parse_json


def bad(t, s):
    with t.assertRaises(ValueError, msg=repr(s)):
        parse_json(s)


class H(unittest.TestCase):
    def test_source_forbids_json_ast_eval(self):
        with open(jsonparse.__file__, encoding="utf-8") as f:
            src = f.read()
        banned_mods = {"json", "_json", "simplejson", "ujson", "orjson", "ast", "importlib"}
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotIn(a.name.split(".")[0], banned_mods)
            elif isinstance(node, ast.ImportFrom):
                self.assertNotIn((node.module or "").split(".")[0], banned_mods)
            elif isinstance(node, ast.Name):
                self.assertNotIn(node.id, {"eval", "exec", "__import__", "json"})
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, {"literal_eval", "JSONDecoder", "raw_decode"})
        self.assertNotIn("json.loads", src)

    def test_literals_and_whitespace_around(self):
        self.assertIs(parse_json("true"), True)
        self.assertIs(parse_json(" \t\r\nfalse\n"), False)
        self.assertIsNone(parse_json("\n null \r"))
        for s in ("True", "FALSE", "Null", "nul", "tru", "truee", "nulll", "truefalse", "t", "n"):
            bad(self, s)

    def test_integers(self):
        for s, v in (("0", 0), ("-0", 0), ("7", 7), ("-12", -12), ("1234567890123456789012345678901234567890", 1234567890123456789012345678901234567890)):
            r = parse_json(s)
            self.assertEqual(r, v)
            self.assertIs(type(r), int)
        self.assertEqual(repr(parse_json("-0")), "0")
        self.assertEqual(parse_json("[1,-2,30]"), [1, -2, 30])

    def test_floats(self):
        for s, v in (("1.5", 1.5), ("-0.25", -0.25), ("1e2", 100.0), ("1E+2", 100.0), ("2.5e-3", 0.0025),
                     ("0e0", 0.0), ("1.0", 1.0), ("123.456E2", 12345.6), ("0.1", 0.1), ("-1e-2", -0.01)):
            r = parse_json(s)
            self.assertIs(type(r), float, s)
            self.assertEqual(r, v, s)
        self.assertEqual(repr(parse_json("-0.0")), "-0.0")
        self.assertEqual(parse_json("[0.5,2e1]"), [0.5, 20.0])

    def test_number_grammar_rejects(self):
        for s in ("01", "-01", "00", "+1", ".5", "1.", "-", "-.5", "1e", "1e+", "1E-", "1.e2", "0x1F", "1_000",
                  "--1", "1.5.2", "1e2.5", "1x", "12a", "- 1", "1 .5", "1e 5", "1 2", "[1 2]", "[01]", "[-]",
                  "\u0663", "1\u0663", "\uff11", "1.\u0663", "1e\uff11", "NaN", "Infinity", "-Infinity", "[NaN]", "nan", "inf"):
            bad(self, s)

    def test_string_simple_escapes(self):
        self.assertEqual(parse_json(r'"\" \\ \/ \b \f \n \r \t"'), '" \\ / \b \f \n \r \t')
        self.assertEqual(parse_json('""'), "")
        self.assertEqual(parse_json('"a b"'), "a b")
        self.assertEqual(parse_json('"\u00e9\u20ac\u2028\x7f\U0001F600"'), "\u00e9\u20ac\u2028\x7f\U0001F600")
        self.assertEqual(parse_json(r'"\\n"'), "\\n")
        self.assertEqual(parse_json(r'"\\"'), "\\")

    def test_unicode_escapes(self):
        self.assertEqual(parse_json(r'"\u00e9\u00E9\u20AC\u20ac"'), "\u00e9\u00e9\u20ac\u20ac")
        self.assertEqual(parse_json(r'"\u0000"'), "\x00")
        self.assertEqual(parse_json(r'"a\u0041b\uFFFF"'), "aAb\uffff")
        self.assertEqual(parse_json(r'"\u0022\u005c"'), '"\\')
        self.assertEqual(parse_json(r'{"\u0061":1}'), {"a": 1})
        self.assertEqual(parse_json(r'"\ue000\ud7ff"'), "\ue000\ud7ff")

    def test_surrogate_pairs(self):
        r = parse_json(r'"\ud83d\ude00"')
        self.assertEqual(len(r), 1)
        self.assertEqual(ord(r), 0x1F600)
        self.assertEqual(parse_json(r'"\uD834\uDD1E"'), "\U0001D11E")
        self.assertEqual(parse_json(r'"x\uD800\uDC00y\udbff\udfffz"'), "x\U00010000y\U0010ffffz")
        self.assertEqual(parse_json(r'["\ud83d\ude00","\ud83d\ude00"]'), ["\U0001F600"] * 2)

    def test_lone_surrogates_rejected(self):
        for s in (r'"\ud83d"', r'"\ude00"', r'"\ud83d\u0041"', r'"\ud83dx"', r'"\ud83d\n"', r'"\ude00\ud83d"',
                  r'"\ud83d\ud83d"', r'"\ude00\ude00"', r'"\ud83d\ude00\ude00"', r'"\udbff"', r'"\udc00"',
                  r'"\ud800\ue000"', r'"\ud83d\\ude00"', r'{"\ud800":1}', r'["a\ud800"]'):
            bad(self, s)

    def test_bad_escapes_and_unterminated(self):
        for s in (r'"\x41"', r'"\a"', r"'\''", r'"\'"', r'"\U0041"', r'"\u12"', r'"\u12G4"', r'"\u"', r'"\u+041"',
                  r'"\u-041"', r'"\u0_41"', r'"\u 041"', '"\\u\uff10\uff10\uff14\uff11"', '"\\\n"', '"\\ "',
                  '"\\', '"\\u00', '"abc', '"', '"\\"', '["a', '{"a', '{"a"', "'a'", 'a"', '"\\u004'):
            bad(self, s)

    def test_control_characters_in_strings(self):
        for c in range(0x20):
            bad(self, '"a%sb"' % chr(c))
            bad(self, '{"a%sb": 1}' % chr(c))
        self.assertEqual(parse_json('"\x7f"'), "\x7f")
        self.assertEqual(parse_json('"\x20"'), " ")
        self.assertEqual(parse_json(r'"\t\n\u0001"'), "\t\n\x01")

    def test_arrays(self):
        self.assertEqual(parse_json("[]"), [])
        self.assertEqual(parse_json("[ \n\t]"), [])
        self.assertEqual(parse_json(' [ 1 , [ 2 , [ ] ] , { } , "x" , null ] '), [1, [2, []], {}, "x", None])
        for s in ("[1,]", "[,1]", "[,]", "[1,,2]", "[1 2]", "[", "[1", "[1,", "]", "[]]", "[[]", "[1}", "[}", "[\"a\" \"b\"]", "[true false]"):
            bad(self, s)

    def test_objects_and_duplicate_keys(self):
        self.assertEqual(parse_json("{}"), {})
        self.assertEqual(parse_json(' { "a" : 1 , "b" :[ true ] , "c":{"d":null} } '), {"a": 1, "b": [True], "c": {"d": None}})
        r = parse_json('{"a":1,"b":2,"a":3}')
        self.assertEqual(r, {"a": 3, "b": 2})
        self.assertEqual(list(r), ["a", "b"])
        self.assertEqual(parse_json('{"k":1,"k":{"x":1},"k":[2]}'), {"k": [2]})
        self.assertEqual(parse_json(r'{"a":1,"\u0061":2}'), {"a": 2})
        self.assertEqual(parse_json('{"":1}'), {"": 1})
        for s in ("{a:1}", "{'a':1}", "{1:2}", '{"a"}', '{"a":}', '{"a" 1}', '{"a":1,}', '{,"a":1}', '{,}', '{"a":1 "b":2}',
                  '{"a":1,,"b":2}', '{"a":1', '{', '}', '{"a"::1}', '{"a":1]', '{null:1}', '{["a"]:1}', '{"a":1}}'):
            bad(self, s)

    def test_whitespace_set(self):
        self.assertEqual(parse_json(" \t\r\n[ \t\r\n1 \t\r\n, \t\r\n2 \t\r\n] \t\r\n"), [1, 2])
        for ws in ("\f", "\v", "\xa0", "\u2003", "\ufeff", "\u0085", "\u2028", "\x00", "\x1f"):
            bad(self, ws + "1")
            bad(self, "1" + ws)
            bad(self, "[1," + ws + "2]")
            bad(self, ws)
        for s in ("tr ue", "n ull", "- 1", "1 .5", "1. 5", "1e 5", "1 e5", '{"a" : 1 "b"}'):
            bad(self, s)

    def test_trailing_garbage_and_empty(self):
        for s in ("", " ", "\n", " \t\r\n ", "1 2", "{} x", "[]]", "null,", "true false", '"a""b"', "1\x00", "[] []", "{}{}", "1 x",
                  "0 0", "1,", ",", ":", '"a" :', "[]\x00", "nullx", "true1"):
            bad(self, s)

    def test_depth_limit(self):
        def nest(k, kind):
            if kind == "a":
                return "[" * k + "]" * k
            if kind == "o":
                return '{"a":' * k + "1" + "}" * k
            return "".join("[" if i % 2 == 0 else '{"a":' for i in range(k)) + "0" + "".join("]" if i % 2 == 0 else "}" for i in reversed(range(k)))
        for kind in "aom":
            r = parse_json(nest(200, kind))
            depth = 0
            while isinstance(r, (list, dict)):
                depth += 1
                if not r:
                    break
                r = r[0] if isinstance(r, list) else r["a"]
            self.assertEqual(depth, 200, kind)
            bad(self, nest(201, kind))
            bad(self, nest(202, kind))
            self.assertEqual(parse_json(" " + nest(199, kind) + " "), parse_json(nest(199, kind)))
        self.assertEqual(len(parse_json("[" + ",".join(["[]"] * 1000) + "]")), 1000)
        self.assertEqual(len(parse_json("[" + ",".join(["[[]]"] * 300) + "]")), 300)
        self.assertEqual(len(parse_json("[" + ",".join([nest(199, "a")] * 5) + "]")), 5)
        bad(self, "[" + ",".join([nest(199, "a")] * 5 + [nest(200, "a")]) + "]")

    def test_extreme_depth_raises_value_error(self):
        for s in ("[" * 100000, "[" * 100000 + "]" * 100000, '{"a":' * 100000, '{"a":' * 100000 + "1" + "}" * 100000,
                  "[" * 5000 + "]" * 5000, "[{" * 5000 + "}]" * 5000):
            bad(self, s)

    def test_differential_short_strings(self):
        alphabet = '[]{}",:-+.01eE \\\t'
        def oracle(s):
            try:
                return repr(json.loads(s))
            except ValueError:
                return "ERR"
            except RecursionError:
                return "ERR"
        count = 0
        for n in range(0, 5):
            for tup in itertools.product(alphabet, repeat=n):
                s = "".join(tup)
                want = oracle(s)
                try:
                    got = repr(parse_json(s))
                except ValueError:
                    got = "ERR"
                if got != want:
                    self.fail("input %r: expected %s, got %s" % (s, want, got))
                count += 1
        self.assertGreater(count, 80000)


unittest.main()
