import os, subprocess, sys, unittest
from decimal import Decimal
sys.path.insert(0, os.environ["SRC"])
from sql_where import evaluate

R = {'a': 1, 'b': 2, 's': 'x', 'n': None, 'flag': True, 'off': False, 'd': Decimal('2.50'), 'e': ''}


class H(unittest.TestCase):
    def check(self, table, row=R):
        for expr, want in table:
            self.assertIs(evaluate(expr, dict(row)), want, expr)

    def raises(self, exc, exprs, row=R):
        for expr in exprs:
            with self.assertRaises(exc, msg=expr):
                evaluate(expr, dict(row))

    def test_comparisons(self):
        self.check([('a = 1', True), ('a <> 1', False), ('a != 2', True), ('a < 2', True), ('a <= 1', True),
                    ('a > 1', False), ('a >= 1', True), ('b > a', True), ("s = 'x'", True), ("s > 'w'", True)])

    def test_null_comparisons(self):
        self.check([('a = NULL', None), ('NULL = NULL', None), ('n = n', None), ('n <> 1', None), ("n = 'x'", None),
                    ('NULL = TRUE', None), ('n < NULL', None), ("NULL <> 'x'", None)])

    def test_is_null(self):
        self.check([('n IS NULL', True), ('n IS NOT NULL', False), ('a IS NULL', False), ('NULL IS NULL', True),
                    ('e IS NULL', False), ('off IS NOT NULL', True), ('NOT n IS NULL', False)])

    def test_kleene_and_or_not(self):
        self.check([('n = 1 AND a = 2', False), ('n = 1 AND a = 1', None), ('n = 1 OR a = 1', True),
                    ('n = 1 OR a = 2', None), ('NOT n = 1', None), ('NOT (n = 1 OR a = 2)', None),
                    ('NOT (n = 1 AND a = 2)', True), ('NULL AND FALSE', False), ('NULL OR TRUE', True),
                    ('NULL AND NULL', None), ('NOT NULL', None), ('NOT NOT TRUE', True)])

    def test_precedence(self):
        self.check([('TRUE OR TRUE AND FALSE', True), ('(TRUE OR TRUE) AND FALSE', False),
                    ('NOT FALSE AND FALSE', False), ('NOT (FALSE AND FALSE)', True), ('NOT a = 2 AND b = 2', True),
                    ('FALSE AND FALSE OR TRUE', True), ('a = 1 OR NOT a = 1 AND FALSE', True)])

    def test_in_lists(self):
        self.check([('a IN (1, 2)', True), ('a IN (2, 3)', False), ('a IN (2, NULL)', None), ('a IN (1, NULL)', True),
                    ('n IN (1, 2)', None), ('NULL IN (NULL)', None), ("s IN ('y', 'x')", True), ('a IN (b, 1.0)', True)])

    def test_not_in_with_null(self):
        self.check([('a NOT IN (2, NULL)', None), ('a NOT IN (1, NULL)', False), ('a NOT IN (2, 3)', True),
                    ('n NOT IN (1)', None), ('NOT a IN (2, NULL)', None)])

    def test_in_type_errors_even_after_match(self):
        self.raises(TypeError, ["a IN (1, 'a')", "a IN ('a', 1)", 'a IN (1, TRUE)', "s NOT IN ('x', 2)"])
        self.check([("n IN (1, 'a')", None), ("a IN (NULL, 1)", True)])

    def test_between(self):
        self.check([('a BETWEEN 0 AND 1', True), ('a BETWEEN 1 AND 1', True), ('a BETWEEN 2 AND 3', False),
                    ('a BETWEEN 3 AND 0', False), ('a NOT BETWEEN 2 AND 3', True), ("s BETWEEN 'a' AND 'z'", True),
                    ('d BETWEEN 2.5 AND 2.50', True)])

    def test_between_with_null(self):
        self.check([('5 BETWEEN NULL AND 3', False), ('5 BETWEEN NULL AND 7', None), ('5 BETWEEN 7 AND NULL', False),
                    ('5 BETWEEN 1 AND NULL', None), ('n BETWEEN 1 AND 2', None), ('5 NOT BETWEEN NULL AND 3', True),
                    ('5 NOT BETWEEN NULL AND 7', None)])

    def test_between_and_binding(self):
        self.check([('a BETWEEN 0 AND 2 AND b = 2', True), ('a BETWEEN 0 AND 2 AND b = 3', False),
                    ('b = 3 OR a BETWEEN 0 AND 2 AND flag', True), ('NOT a BETWEEN 0 AND 2 OR TRUE', True)])

    def test_like_basic(self):
        self.check([("s LIKE 'x'", True), ("s LIKE '_'", True), ("s LIKE '%'", True), ("e LIKE '%'", True),
                    ("e LIKE '_'", False), ("'abc' LIKE 'a%c'", True), ("'abc' LIKE 'A%'", False),
                    ("'abc' LIKE 'b'", False), ("'abc' LIKE '%b'", False), ("'abc' LIKE '%b%'", True),
                    ("'ab' LIKE 'a__'", False), ("'abc' NOT LIKE 'a_c'", False), ("'abc' LIKE '%%%c'", True)])

    def test_like_literal_metacharacters(self):
        self.check([("'a.c' LIKE 'a.c'", True), ("'abc' LIKE 'a.c'", False), ("'a+' LIKE 'a+'", True),
                    ("'aa' LIKE 'a+'", False), ("'a\\b' LIKE 'a\\b'", True), ("'a%' LIKE 'a\\%'", False),
                    ("'[x]' LIKE '[x]'", True), ("'x' LIKE '[x]'", False), ("'a^$' LIKE '_^$'", True),
                    ("'(a|b)' LIKE '(a|b)'", True), ("'a' LIKE '(a|b)'", False)])

    def test_like_newlines(self):
        self.check([("'a\nb' LIKE 'a_b'", True), ("'a\nb\n' LIKE 'a%'", True), ("'a\n' LIKE 'a'", False),
                    ("'\n' LIKE '_'", True)])

    def test_like_escape(self):
        self.check([("'10%' LIKE '10!%' ESCAPE '!'", True), ("'100' LIKE '10!%' ESCAPE '!'", False),
                    ("'a_b' LIKE 'a#_b' ESCAPE '#'", True), ("'axb' LIKE 'a#_b' ESCAPE '#'", False),
                    ("'a#b' LIKE 'a##b' ESCAPE '#'", True), ("'a%b' LIKE 'a%%b' ESCAPE '%'", True),
                    ("'axb' LIKE 'a%%b' ESCAPE '%'", False), ("'a\\b' LIKE 'a\\\\b' ESCAPE '\\'", True)])

    def test_like_escape_errors(self):
        self.raises(ValueError, ["'a' LIKE 'a!' ESCAPE '!'", "'ab' LIKE 'a!b' ESCAPE '!'", "'a' LIKE 'a' ESCAPE ''",
                                 "'a' LIKE 'a' ESCAPE '!!'", "'zz' LIKE 'x%!' ESCAPE '!'"])

    def test_like_nulls_and_types(self):
        self.check([("n LIKE 'a'", None), ("s LIKE n", None), ("s LIKE 'x' ESCAPE n", None),
                    ("n LIKE 'a!' ESCAPE '!'", None), ("n NOT LIKE '%'", None)])
        self.raises(TypeError, ["a LIKE '1'", "s LIKE 1", "s LIKE 'x' ESCAPE 1", 'flag LIKE TRUE'])

    def test_like_speed(self):
        code = ("import os, sys; sys.path.insert(0, os.environ['SRC']); from sql_where import evaluate\n"
                "r = evaluate('x LIKE ' + chr(39) + '%a' * 12 + '%b' + chr(39), {'x': 'a' * 3000})\n"
                "assert r is False, r\n"
                "assert evaluate('x LIKE ' + chr(39) + '%a' * 12 + '%' + chr(39), {'x': 'a' * 3000}) is True\n")
        try:
            done = subprocess.run([sys.executable, '-c', code], env=dict(os.environ), capture_output=True, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail('LIKE matching too slow')
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_exact_numbers(self):
        self.check([('0.1 = 0.10', True), ('1 = 1.0', True), ('1. = 1', True), ('.5 = 0.5', True), ('-0 = 0', True),
                    ('d = 2.5', True), ('d > 2.49999999999999999999999', True), ('+3 = 3', True), ('007 = 7', True),
                    ('a > -1', True), ('a=-1', False)],
                   R)
        self.check([('x = 0.1', True), ('x < 0.10000000000000000001', True), ('y = 3', True)],
                   {'x': Decimal('0.1'), 'y': Decimal('3.000')})

    def test_huge_numbers(self):
        big = 10 ** 5000
        self.check([('x = 1' + '0' * 5000, True), ('x < 1' + '0' * 4999 + '1', True), ('x > 9' * 1 + '9' * 4999, True)],
                   {'x': big})
        self.check([('x = 12345678901234567890123456789012345678901234567890.000000000000000000001', False),
                    ('x < 12345678901234567890123456789012345678901234567890.000000000000000000001', True)],
                   {'x': 12345678901234567890123456789012345678901234567890})

    def test_strings(self):
        self.check([("'it''s' = s", False), ("'it''s' LIKE 'it_s'", True), ("'' = e", True), ("'a' < 'a '", True),
                    ("'B' < 'a'", True), ("'a\"b' LIKE '%\"%'", True), ("'é' > 'z'", True)],
                   R)
        self.check([("q = 'it''s'", True), ("q LIKE '%''%'", True)], {'q': "it's"})

    def test_bool_values(self):
        self.check([('flag', True), ('off', False), ('n', None), ('TRUE', True), ('NOT flag', False),
                    ('flag = TRUE', True), ('flag <> off', True), ('off != FALSE', False), ('flag AND a > 0', True),
                    ('off OR n', None), ('(flag)', True), ('flag IN (FALSE, TRUE)', True)])

    def test_bool_type_errors(self):
        self.raises(TypeError, ['flag < TRUE', 'flag >= off', 'a = TRUE', 'flag = 1', 'off = 0', 'a', "s", "'x'", '1',
                                'flag BETWEEN FALSE AND TRUE', 'a IN (TRUE)'])

    def test_mixed_type_errors(self):
        self.raises(TypeError, ["a = 'x'", "'1' = 1", "s < 2", "d = '2.50'", "a BETWEEN 0 AND 'z'"])

    def test_column_value_types(self):
        self.raises(TypeError, ['f = 1', 'f IS NULL', 'nan = 1', 'nan IS NULL', 'inf > 0', 'l IS NOT NULL', 'by = 1'],
                    {'f': 1.0, 'nan': Decimal('NaN'), 'inf': Decimal('Infinity'), 'l': [1], 'by': b'x'})
        self.check([('i = 1', True), ('t', True)], {'i': 1, 't': True})

    def test_no_short_circuit(self):
        self.raises(KeyError, ['FALSE AND missing = 1', 'TRUE OR missing', 'n IS NULL OR zz IS NULL',
                               'a IN (1, zz)', "s LIKE 'x' ESCAPE zz"])
        self.raises(TypeError, ["TRUE OR 1 = 'a'", "FALSE AND a = 'x'", "NOT (TRUE OR a)"])

    def test_error_order(self):
        self.raises(TypeError, ["a = 'x' AND missing = 1", "a BETWEEN 'x' AND missing"])
        self.raises(KeyError, ["missing = 1 AND a = 'x'"])
        self.raises(ValueError, ["missing = 1 AND a = 'x' AND", "a = 'x' OR (", "zz LIKE 'a' ESCAPE '!!' OR )"])

    def test_identifiers_and_keywords(self):
        row = {'price': 5, 'Price': 7, 'and': 1, 'a b': 2, 'x"y': 3, 'ÿ': 4, '_k9': 6}
        self.check([('Price = 5', True), ('PRICE = 5', True), ('"Price" = 7', True), ('"and" = 1', True),
                    ('"a b" = 2', True), ('"x""y" = 3', True), ('_K9 = 6', True), ('price BeTwEeN 1 aNd 5', True),
                    ('price iS nOt NuLl', True), ('price In (5)', True), ('tRuE', True)], row)
        self.raises(KeyError, ['"price " = 1', '"PRICE" = 5', 'priced = 1'], row)

    def test_syntax_errors(self):
        self.raises(ValueError, ['', '   ', 'a =', 'a = 1 AND', '(a = 1', 'a = 1)', 'a == 1', 'a =< 1', 'a = 1 = TRUE',
                                 'a < b < 3', 'n IS NULL IS NULL', 'a IS 1', 'a NOT NULL', 'a NOT = 1', '(a) = 1',
                                 'a IN ()', 'a IN (1,)', 'a IN 1', 'a BETWEEN 1', 'a BETWEEN 1 OR 2', 'a LIKE',
                                 "s LIKE 'x' ESCAPE", 'AND', 'NOT', 'a = 1 b = 2', 'and = 1', 'a = and',
                                 'TRUE TRUE', 'a IN (1 2)', 'a ! = 1', '[a] = 1', 'a = 1;'])

    def test_lexical_errors(self):
        self.raises(ValueError, ["s = 'x", 's = "x', '"" = 1', 'a = 1e3', 'a = 1.2.3', 'a = 12abc', 'a = 1..2',
                                 'a = - 5', 'a = -b', 'a = --1', 'a = ٣', 'a = 1', 'a = 1 -- comment',
                                 'a = 0x10', 'a = 1_000', 'é = 1', 'a = `x`'])

    def test_whitespace(self):
        self.check([('a=1', True), ('\ta\n=\r1\f', True), ('\va = 1\v', True), ("a=1 AND(b=2)", True), ("(a=1)OR(b=3)", True), ("s='x'AND a=1", True)])
        self.raises(ValueError, ['a=1AND b=2', 'a = 1.AND TRUE'])

    def test_type_errors_arguments(self):
        for args in [(None, {}), (b'a = 1', {'a': 1}), ('a = 1', [('a', 1)]), ('a = 1', None)]:
            with self.assertRaises(TypeError, msg=repr(args)):
                evaluate(*args)

    def test_returns_exact_bool(self):
        for expr in ['a = 1', 'a = 2', 'flag', 'a IN (1)', "s LIKE 'x'", 'a BETWEEN 0 AND 2', 'n IS NULL']:
            self.assertIn(type(evaluate(expr, dict(R))), (bool,), expr)

    def test_syntax_checked_before_evaluation(self):
        self.raises(ValueError, ['missing = 1 OR', "a = 'x' AND (", 'f = 1 AND AND'], {'a': 1, 'f': 1.0})

unittest.main()
