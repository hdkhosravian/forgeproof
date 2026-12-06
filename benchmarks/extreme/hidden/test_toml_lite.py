import datetime as dt
import math
import os
import sys
import unittest

sys.path.insert(0, os.environ["SRC"])
from toml_lite import loads

UTC = dt.timezone.utc


def tz(h, m=0):
    return dt.timezone(dt.timedelta(hours=h, minutes=m))


class H(unittest.TestCase):
    def ok(self, table):
        for text, want in table:
            got = loads(text)
            self.assertEqual(got, want, repr(text))

    def val(self, table):
        for v, want in table:
            got = loads('x = ' + v)['x']
            self.assertEqual(got, want, v)
            self.assertIs(type(got), type(want), v)

    def bad(self, texts):
        for text in texts:
            with self.assertRaises(ValueError, msg=repr(text)):
                loads(text)

    # ---- keys
    def test_bare_and_quoted_keys(self):
        self.ok([('a = 1', {'a': 1}), ('A-b_9 = 1', {'A-b_9': 1}), ('1234 = 1', {'1234': 1}),
                 ('true = 1', {'true': 1}), ('"a b" = 1', {'a b': 1}), ("'c\\d' = 1", {'c\\d': 1}),
                 ('"" = 1', {'': 1}), ("'' = 1", {'': 1}), ('"\\u00e9" = 1', {'é': 1})])

    def test_dotted_keys(self):
        self.ok([('a.b.c = 1', {'a': {'b': {'c': 1}}}), ('a . b = 1', {'a': {'b': 1}}),
                 ('3.14 = 1', {'3': {'14': 1}}), ('a."b.c" = 1', {'a': {'b.c': 1}}),
                 ("a.'' = 1", {'a': {'': 1}}), ('a.b = 1\na.c = 2', {'a': {'b': 1, 'c': 2}})])

    def test_bad_keys(self):
        self.bad(['é = 1', 'a. = 1', '.a = 1', '= 1', 'a b = 1', 'a..b = 1', '"""a""" = 1', 'a = ', 'a\n= 1',
                  'a =\n1', 'a', '"a\nb" = 1'])

    def test_duplicate_keys(self):
        self.bad(['a = 1\na = 2', 'a = 1\n"a" = 2', "a = 1\n'a' = 2", 'a.b = 1\na.b = 2', 'a = 1\na.b = 2',
                  'a.b = 1\na = 2'])

    # ---- strings
    def test_basic_escapes(self):
        self.val([(r'"\b\t\n\f\r\"\\"', '\b\t\n\f\r"\\'), (r'"\u00E9\u00e9"', 'éé'), (r'"\U0001F600"', '\U0001F600'),
                  (r'"\U0010FFFF"', '\U0010FFFF'), (r'"\u0000"', '\x00'), ('"tab\there"', 'tab\there'),
                  ('"é ☃"', 'é ☃'), ('""', '')])

    def test_bad_escapes(self):
        self.bad(['x = "' + e + '"' for e in [r'\e', r'\x41', r'\a', r"\'", '\\ ', r'\uD800', r'\uDFFF',
                                              r'\U00110000', r'\u12', r'\u12G4', r'\U0001F60', r'\u+123',
                                              r'\u_123', r'\0', '\\']])

    def test_string_control_chars(self):
        self.bad(['x = "a\x01b"', 'x = "a\x7fb"', 'x = "a\nb"', "x = 'a\x00'", "x = 'a\nb'", 'x = "a\x1fb"',
                  'x = """a\x08"""', "x = '''a\x7f'''", 'x = "abc', "x = 'abc"])

    def test_literal_strings(self):
        self.val([(r"'C:\Users\n'", r'C:\Users\n'), ("'a\"b'", 'a"b'), ("''", ''), ("'tab\t'", 'tab\t')])

    def test_multiline_basic(self):
        self.val([('"""\nabc"""', 'abc'), ('"""\n\nabc"""', '\nabc'), ('"""a\nb"""', 'a\nb'),
                  ('"""\r\na\r\nb"""', 'a\nb'), ('""""""', ''), ('"""a"b""c"""', 'a"b""c'),
                  ('"""a""""', 'a"'), ('"""a"""""', 'a""'), ('""""a"""', '"a'), ('"""""a"""', '""a'),
                  ('""""""""', '""'), ('"""\\""""', '"'), ('"""\\""""""', '"""'), ('"""a\\tb"""', 'a\tb'), ('""" a"""', ' a')])

    def test_line_ending_backslash(self):
        self.val([('"""a \\\n   b"""', 'a b'), ('"""a\\  \t\n\n  \n  b"""', 'ab'), ('"""a\\\n"""', 'a'),
                  ('"""\\\n  a"""', 'a'), ('"""a\\\r\n  b"""', 'ab'), ('"""a\\\\\nb"""', 'a\\\nb'),
                  ('"""a\\\\\\\nb"""', 'a\\b')])
        self.bad(['x = """a\\ b"""', 'x = """a\\  b\n"""', 'x = """a"""""""'])

    def test_multiline_literal(self):
        self.val([("'''\nabc'''", 'abc'), ("'''a\\\n  b'''", 'a\\\n  b'), ("'''a''''", "a'"),
                  ("'''a'''''", "a''"), ("''''''", ''), ("'''\\n'''", '\\n'), ("'''a\r\nb'''", 'a\nb')])
        self.bad(["x = '''a''''''", "x = '''abc"])

    # ---- integers
    def test_integers(self):
        self.val([('0', 0), ('+0', 0), ('-0', 0), ('+99', 99), ('-17', -17), ('1_000', 1000), ('5_349_221', 5349221),
                  ('0xDEADbeef', 0xDEADBEEF), ('0xdead_beef', 0xDEADBEEF), ('0x00ff', 255), ('0o755', 0o755),
                  ('0o0_7', 7), ('0b1101_0110', 0b11010110), ('0b0', 0)])

    def test_integer_range(self):
        self.val([('9223372036854775807', 2 ** 63 - 1), ('-9223372036854775808', -2 ** 63),
                  ('0x7FFFFFFFFFFFFFFF', 2 ** 63 - 1), ('0o777777777777777777777', 2 ** 63 - 1),
                  ('0b' + '1' * 63, 2 ** 63 - 1)])
        self.bad(['x = 9223372036854775808', 'x = -9223372036854775809', 'x = 0x8000000000000000',
                  'x = 0xFFFFFFFFFFFFFFFF', 'x = 0o1000000000000000000000', 'x = 0b1' + '0' * 63,
                  'x = 99999999999999999999'])

    def test_bad_integers(self):
        self.bad(['x = ' + v for v in ['01', '+01', '-00', '00', '_1', '1_', '1__0', '0x_1', '0x1_', '0X1', '0O7',
                                       '0B1', '+0x1', '-0x1', '-0b1', '0x', '0o8', '0b2', '0xg', '1-2', '1 2',
                                       '١', '1_000_', '0_1', '+', '-', '++1']])

    # ---- floats
    def test_floats(self):
        self.val([('1.0', 1.0), ('+1.5', 1.5), ('-0.01', -0.01), ('5e+22', 5e22), ('1e06', 1e6), ('-2E-2', -0.02),
                  ('6.626e-34', 6.626e-34), ('224_617.445_991', 224617.445991), ('1_0.0_1e1_0', 10.01e10),
                  ('0.0', 0.0), ('0e0', 0.0), ('1e0', 1.0), ('1e-400', 0.0)])
        self.assertEqual(math.copysign(1, loads('x = -0.0')['x']), -1)

    def test_special_floats(self):
        for v, sign in [('inf', 1), ('+inf', 1), ('-inf', -1)]:
            got = loads('x = ' + v)['x']
            self.assertTrue(math.isinf(got) and math.copysign(1, got) == sign, v)
        for v in ['nan', '+nan', '-nan']:
            got = loads('x = ' + v)['x']
            self.assertIsInstance(got, float)
            self.assertTrue(math.isnan(got), v)
        self.bad(['x = ' + v for v in ['Inf', 'NaN', 'infinity', 'INF', '+-inf', 'nan1']])

    def test_bad_floats(self):
        self.bad(['x = ' + v for v in ['1.', '.5', '+.5', '1.e5', '1._5', '1_.0', '1e_1', '1_e1', '1e1_', '1e',
                                       '1e+', 'e5', '00.5', '01.5', '-01.5', '1.5.5', '1e5e5', '3.14_', '1..5',
                                       '1e400', '-1e400', '1.7976931348623159e308']])

    # ---- booleans and stray values
    def test_booleans(self):
        self.val([('true', True), ('false', False)])
        self.bad(['x = True', 'x = FALSE', 'x = truex', 'x = tru', 'x = yes', 'x = 1 2', 'x = true false'])

    # ---- dates and times
    def test_offset_datetimes(self):
        self.val([('1979-05-27T07:32:00Z', dt.datetime(1979, 5, 27, 7, 32, tzinfo=UTC)),
                  ('1979-05-27t07:32:00z', dt.datetime(1979, 5, 27, 7, 32, tzinfo=UTC)),
                  ('1979-05-27 07:32:00Z', dt.datetime(1979, 5, 27, 7, 32, tzinfo=UTC)),
                  ('1979-05-27T00:32:00-07:00', dt.datetime(1979, 5, 27, 0, 32, tzinfo=tz(-7))),
                  ('1979-05-27T00:32:00.999999-07:30', dt.datetime(1979, 5, 27, 0, 32, 0, 999999, tzinfo=tz(-7, -30))),
                  ('1979-05-27T00:32:00+05:45', dt.datetime(1979, 5, 27, 0, 32, tzinfo=tz(5, 45))),
                  ('1979-05-27T00:32:00-00:00', dt.datetime(1979, 5, 27, 0, 32, tzinfo=UTC))])
        for v, off in [('1979-05-27T00:32:00-07:30', -27000), ('1979-05-27T00:32:00+23:59', 86340),
                       ('2000-01-01T00:00:00Z', 0)]:
            self.assertEqual(loads('x = ' + v)['x'].utcoffset().total_seconds(), off, v)

    def test_local_datetimes(self):
        self.val([('1979-05-27T07:32:00', dt.datetime(1979, 5, 27, 7, 32)),
                  ('1979-05-27 07:32:00.5', dt.datetime(1979, 5, 27, 7, 32, 0, 500000)),
                  ('1979-05-27T07:32:00.123', dt.datetime(1979, 5, 27, 7, 32, 0, 123000)),
                  ('1979-05-27T07:32:00.9999999', dt.datetime(1979, 5, 27, 7, 32, 0, 999999)),
                  ('1979-05-27T07:32:00.1234565', dt.datetime(1979, 5, 27, 7, 32, 0, 123456)),
                  ('1979-05-27', dt.date(1979, 5, 27)), ('2000-02-29', dt.date(2000, 2, 29)),
                  ('07:32:00', dt.time(7, 32)), ('00:00:00.000001', dt.time(0, 0, 0, 1)),
                  ('23:59:59.99999999', dt.time(23, 59, 59, 999999))])
        self.assertIsNone(loads('x = 1979-05-27T07:32:00')['x'].tzinfo)
        self.ok([('d = 1979-05-27 # c', {'d': dt.date(1979, 5, 27)}),
                 ('d = 1979-05-27  \n', {'d': dt.date(1979, 5, 27)}),
                 ('d = [1979-05-27, 07:32:00]', {'d': [dt.date(1979, 5, 27), dt.time(7, 32)]})])

    def test_bad_datetimes(self):
        self.bad(['x = ' + v for v in ['1979-05-27 x', '1979-05-27T', '07:32', '7:32:00', '1979-5-27',
                                       '79-05-27', '1979-05-27T07:32', '2021-02-29', '1979-13-01', '1979-00-10',
                                       '1979-05-32', '24:00:00', '23:60:00', '23:59:60', '07:32:00.',
                                       '1979-05-27T07:32:00+05', '1979-05-27T07:32:00+24:00',
                                       '1979-05-27T07:32:00+05:60', '1979-05-27T07:32:00Z+01:00',
                                       '1979-05-27  07:32:00', '07:32:00Z', '1979-05-27Z', '19790-05-27']])

    # ---- arrays
    def test_arrays(self):
        self.ok([('x = []', {'x': []}), ('x = [1, 2, 3]', {'x': [1, 2, 3]}), ('x = [1,2,]', {'x': [1, 2]}),
                 ('x = [ 1 , "a" , 1.5 , [true] , {y = 1} ]', {'x': [1, 'a', 1.5, [True], {'y': 1}]}),
                 ('x = [\n  1, # one\n  # alone\n  2 # two\n  , # comma\n]', {'x': [1, 2]}),
                 ('x = [ # c\n]', {'x': []}), ('x = [[], [[]]]', {'x': [[], [[]]]}),
                 ('x = [\n"""a\nb""",\n]', {'x': ['a\nb']})])
        self.bad(['x = [,]', 'x = [1,,2]', 'x = [1 2]', 'x = [1,2', 'x = [1,2,,]', 'x = [1]]', 'x = [\n1\n2]',
                  'x = [1, # c ]', 'x = [ , 1]'])

    # ---- inline tables
    def test_inline_tables(self):
        self.ok([('x = {}', {'x': {}}), ('x = { a = 1, b = "z" }', {'x': {'a': 1, 'b': 'z'}}),
                 ('x = {a.b = 1, a.c = 2}', {'x': {'a': {'b': 1, 'c': 2}}}),
                 ('x = {a = {b = {}}}', {'x': {'a': {'b': {}}}}),
                 ('x = {a = [\n1,\n2]}', {'x': {'a': [1, 2]}}), ('x = {"q k" = 1}', {'x': {'q k': 1}})])
        self.bad(['x = {a = 1,}', 'x = {,}', 'x = {\na = 1}', 'x = {a = 1\n}', 'x = {a = 1, \nb = 2}',
                  'x = {a = 1, a = 2}', 'x = {a = {b = 1}, a.c = 2}', 'x = {a.b = 1, a = 2}', 'x = {a = 1 b = 2}',
                  'x = {a}', 'x = {a = 1', 'x = {a = 1} b'])

    def test_inline_tables_are_complete(self):
        self.bad(['x = {}\n[x]', 'x = {}\n[x.y]', 'x = {}\nx.y = 1', 'x = {a = {}}\n[x.a.b]', 'x = {a = 1}\nx.b = 2',
                  'x = {}\n[[x]]', 'x = {a = {}}\nx.a.b = 1', '[t]\nx = {}\n[t.x]', 'x = [{}]\n[x.a]',
                  'x = [{}]\n[[x]]', 'x = []\n[[x]]', 'x = [{a = 1}]\nx.b = 2'])

    # ---- tables
    def test_tables(self):
        self.ok([('[a]\nb = 1\n[c]\nd = 2', {'a': {'b': 1}, 'c': {'d': 2}}), ('[a.b.c]', {'a': {'b': {'c': {}}}}),
                 ('[ a . "b c" . \'d\' ]  # c\nx = 1', {'a': {'b c': {'d': {'x': 1}}}}),
                 ('[a.b]\n[a]\nx = 1', {'a': {'b': {}, 'x': 1}}), ('x = 1\n[a]', {'x': 1, 'a': {}}),
                 ('\n\n  [a]\n\t\tk = 1\n', {'a': {'k': 1}}), ('["a"]\n[a.b]', {'a': {'b': {}}})])
        self.bad(['[]', '[a.]', '[.a]', '[a]x = 1', '[a] b', '[a', 'a]', '[a]]', '[[a]', '[ [a]]', '[[a] ]',
                  '[a]\n[a]', '[a]\n["a"]', '[a.b]\n[a]\n[a]', '[a.b]\n[a.b]', 'a = 1\n[a]', 'a = 1\n[a.b]',
                  '[a]\nb = 1\n[a.b]', '[a]\nb = []\n[a.b]'])

    def test_dotted_vs_header_rules(self):
        self.ok([('[a]\nb.c = 1\n[a.b.d]\ne = 2', {'a': {'b': {'c': 1, 'd': {'e': 2}}}}),
                 ('a.b = 1\n[a.c]', {'a': {'b': 1, 'c': {}}}),
                 ('[a.b.c]\n[a]\nb.d = 1', {'a': {'b': {'c': {}, 'd': 1}}}),
                 ('[x]\na.b.c = 1\n[x.a.b.d]', {'x': {'a': {'b': {'c': 1, 'd': {}}}}}),
                 ('a.b.c = 1\na.b.d = 2\na.e = 3', {'a': {'b': {'c': 1, 'd': 2}, 'e': 3}})])
        self.bad(['[a]\nb.c = 1\n[a.b]', 'a.b = 1\n[a]', '[a.b]\nx = 1\n[a]\nb.y = 2', '[a.b.c]\n[a]\nb.d = 1\n[a.b]',
                  '[a.b.c.d]\nz = 9\n[a]\nb.c.d.k = 1', '[a.b.c]\nz = 9\n[a]\nb.c.t = 1', 'a.b = 1\n[a.b]',
                  'a.b.c = 1\n[a.b]', '[[a]]\nb.c = 1\n[a.b]'])

    def test_arrays_of_tables(self):
        self.ok([('[[a]]\n[[a]]', {'a': [{}, {}]}), ('[[a]]\nx = 1\n[[a]]\nx = 2', {'a': [{'x': 1}, {'x': 2}]}),
                 ('[[p]]\nn = 1\n[p.q]\n[[p]]\nn = 2', {'p': [{'n': 1, 'q': {}}, {'n': 2}]}),
                 ('[[a]]\n[a.b]\n[[a]]\n[a.b]', {'a': [{'b': {}}, {'b': {}}]}),
                 ('[[a]]\n[[a.b]]\n[[a.b]]\n[[a]]\n[[a.b]]', {'a': [{'b': [{}, {}]}, {'b': [{}]}]}),
                 ('[[a.b]]\n[a]\nc = 1', {'a': {'b': [{}], 'c': 1}}),
                 ('[a]\n[[a.b]]\n[[a.b]]\nx = 1', {'a': {'b': [{}, {'x': 1}]}}),
                 ('[[a]]\nb.c = 1\n[[a]]\nb.c = 2', {'a': [{'b': {'c': 1}}, {'b': {'c': 2}}]}),
                 ('[[ a . b ]]', {'a': {'b': [{}]}})])
        self.bad(['[[a]]\n[a]', '[a]\n[[a]]', 'a = []\n[[a]]', 'a = [1]\n[[a]]', 'a = 1\n[[a]]', '[a.b]\n[[a]]',
                  '[[a]]\nb.c = 1\n[a.b]', '[[a]]\nb = 1\n[a.b]', '[[a]]\n[[a.b]]\n[a.b]',
                  'a.b = 1\n[[a]]'])

    # ---- document-level rules
    def test_comments_and_blank(self):
        self.ok([('', {}), ('\n\n', {}), ('# hi\n  # there', {}), ('a = 1 # c', {'a': 1}),
                 ('a = "#" # c # d', {'a': '#'}), ('#é ☃ \t ok\na = 1', {'a': 1}), ('a = 1#', {'a': 1}),
                 ('a = 1\r\nb = 2\r\n', {'a': 1, 'b': 2})])
        self.bad(['# a\x01b', '# \x7f', 'a = 1 # \x00', '[t] # \x1f', 'a = 1\rb = 2', 'a = 1\r', '# x\r',
                  'a = "x\ry"', 'a = """x\ry"""', '\x01'])

    def test_one_statement_per_line(self):
        self.bad(['a = 1 b = 2', 'a = 1, b = 2', '[t] x = 1', 'a = "x" "y"', 'a = [] []', 'a = {} {}', 'a = 1;',
                  'a = 1 2', '[a] [b]'])

    def test_full_document(self):
        doc = ('# This is a TOML document\n'
               'title = "TOML Example"\n\n'
               '[owner]\nname = "Tom Preston-Werner"\ndob = 1979-05-27T07:32:00-08:00\n\n'
               '[database]\nenabled = true\nports = [ 8000, 8001, 8002 ]\n'
               'data = [ ["delta", "phi"], [3.14] ]\ntemp_targets = { cpu = 79.5, case = 72.0 }\n\n'
               '[servers]\n\n[servers.alpha]\nip = "10.0.0.1"\nrole = "frontend"\n\n'
               '[servers.beta]\nip = "10.0.0.2"\nrole = "backend"\n')
        self.assertEqual(loads(doc), {
            'title': 'TOML Example',
            'owner': {'name': 'Tom Preston-Werner', 'dob': dt.datetime(1979, 5, 27, 7, 32, tzinfo=tz(-8))},
            'database': {'enabled': True, 'ports': [8000, 8001, 8002], 'data': [['delta', 'phi'], [3.14]],
                         'temp_targets': {'cpu': 79.5, 'case': 72.0}},
            'servers': {'alpha': {'ip': '10.0.0.1', 'role': 'frontend'},
                        'beta': {'ip': '10.0.0.2', 'role': 'backend'}}})

    def test_types_exact(self):
        r = loads('i = 1\nf = 1.0\ne = 1e0\nb = true\nl = []\nt = {}\nd = 2000-01-01\ns = "1"')
        self.assertEqual({k: type(v) for k, v in r.items()},
                         {'i': int, 'f': float, 'e': float, 'b': bool, 'l': list, 't': dict, 'd': dt.date, 's': str})

    def test_type_error(self):
        for v in [None, b'a = 1', 1, ['a = 1']]:
            with self.assertRaises(TypeError, msg=repr(v)):
                loads(v)


unittest.main()
