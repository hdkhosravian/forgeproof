import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from semver_range import satisfies as s


class H(unittest.TestCase):
    def test_exact_and_equals(self):
        self.assertTrue(s('1.2.3', '1.2.3'))
        self.assertTrue(s('1.2.3', '=1.2.3'))
        self.assertFalse(s('1.2.4', '1.2.3'))
        self.assertTrue(s('1.2.3-rc.1', '1.2.3-rc.1'))

    def test_build_ignored(self):
        self.assertTrue(s('1.2.3+build.5', '=1.2.3+x'))
        self.assertTrue(s('1.2.3+001', '1.2.3'))
        self.assertFalse(s('1.2.3+b', '>1.2.3+a'))

    def test_primitive_comparators(self):
        self.assertTrue(s('1.2.3', '>=1.2.3'))
        self.assertFalse(s('1.2.3', '>1.2.3'))
        self.assertTrue(s('1.2.2', '<1.2.3'))
        self.assertTrue(s('1.2.3', '<=1.2.3'))
        self.assertTrue(s('10.0.0', '>9.99.99'))

    def test_partial_comparators(self):
        self.assertFalse(s('1.0.0', '<1'))
        self.assertTrue(s('0.99.99', '<1'))
        self.assertTrue(s('1.9.9', '<=1'))
        self.assertFalse(s('2.0.0', '<=1'))
        self.assertFalse(s('1.9.9', '>1'))
        self.assertTrue(s('2.0.0', '>1'))
        self.assertTrue(s('1.3.0', '>1.2'))
        self.assertFalse(s('1.2.9', '>1.2'))
        self.assertTrue(s('1.2.0', '>=1.2'))

    def test_star_operators(self):
        self.assertFalse(s('0.0.0', '>*'))
        self.assertFalse(s('0.0.0', '<*'))
        self.assertTrue(s('5.0.0', '<=*'))
        self.assertTrue(s('5.0.0', '>=x'))

    def test_and_or(self):
        self.assertTrue(s('1.5.0', '>=1.2.3 <2.0.0'))
        self.assertFalse(s('2.0.0', '>=1.2.3 <2.0.0'))
        self.assertTrue(s('3.1.0', '1.x || >=3 <4'))
        self.assertFalse(s('2.5.0', '1.x||3.x'))
        self.assertTrue(s('1.5.0', '\t>=1.2.3\t \t<2 ||  9'))

    def test_x_ranges(self):
        self.assertTrue(s('1.9.9', '1.x'))
        self.assertFalse(s('2.0.0', '1.X'))
        self.assertTrue(s('1.2.7', '1.2.*'))
        self.assertFalse(s('1.3.0', '1.2'))
        self.assertTrue(s('0.0.0', '*'))
        self.assertTrue(s('7.8.9', 'x.x.x'))

    def test_caret(self):
        self.assertTrue(s('1.9.0', '^1.2.3'))
        self.assertFalse(s('1.2.2', '^1.2.3'))
        self.assertFalse(s('2.0.0', '^1.2.3'))
        self.assertTrue(s('0.2.9', '^0.2.3'))
        self.assertFalse(s('0.3.0', '^0.2.3'))
        self.assertTrue(s('0.0.3', '^0.0.3'))
        self.assertFalse(s('0.0.4', '^0.0.3'))

    def test_caret_partials(self):
        self.assertTrue(s('0.9.0', '^0'))
        self.assertFalse(s('1.0.0', '^0'))
        self.assertTrue(s('0.0.5', '^0.0'))
        self.assertFalse(s('0.1.0', '^0.0'))
        self.assertTrue(s('1.9.0', '^1.2'))
        self.assertFalse(s('1.1.9', '^1.2'))
        self.assertTrue(s('0.2.0', '^0.2.x'))

    def test_tilde(self):
        self.assertTrue(s('1.2.9', '~1.2.3'))
        self.assertFalse(s('1.3.0', '~1.2.3'))
        self.assertTrue(s('1.9.0', '~1'))
        self.assertFalse(s('2.0.0', '~1'))
        self.assertTrue(s('0.2.0', '~0.2'))
        self.assertFalse(s('0.3.0', '~0.2'))

    def test_hyphen_full(self):
        self.assertTrue(s('1.2.3', '1.2.3 - 2.3.4'))
        self.assertTrue(s('2.3.4', '1.2.3 - 2.3.4'))
        self.assertFalse(s('2.3.5', '1.2.3 - 2.3.4'))

    def test_hyphen_partial(self):
        self.assertTrue(s('2.3.9', '1.2.3 - 2.3'))
        self.assertFalse(s('2.4.0', '1.2.3 - 2.3'))
        self.assertTrue(s('2.9.9', '1.2 - 2'))
        self.assertFalse(s('3.0.0', '1.2 - 2'))
        self.assertTrue(s('1.2.0', '1.2 - 2'))
        self.assertTrue(s('99.0.0', '1.2.3 - *'))

    def test_dash_without_spaces_is_prerelease(self):
        self.assertFalse(s('1.2.3', '1.2.3-2.0.0'))
        self.assertTrue(s('1.2.3-2.0.0', '1.2.3-2.0.0'))

    def test_prerelease_ordering(self):
        chain = ['1.0.0-0', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta',
                 '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1']
        for lo, hi in zip(chain, chain[1:]):
            self.assertTrue(s(lo, '<' + hi), (lo, hi))
            self.assertFalse(s(hi, '<' + lo), (lo, hi))
        self.assertTrue(s('1.0.0-rc.1', '>=1.0.0-0 <1.0.0'))
        self.assertTrue(s('1.0.0-B', '<1.0.0-a'))

    def test_prerelease_rule(self):
        self.assertTrue(s('1.2.3-beta', '>=1.2.3-alpha'))
        self.assertFalse(s('1.2.4-beta', '>=1.2.3-alpha'))
        self.assertFalse(s('1.2.3-beta', '>1.0.0'))
        self.assertFalse(s('1.0.0-beta', '*'))
        self.assertTrue(s('1.2.3-beta', '>1.0.0 <=1.2.3-rc'))
        self.assertTrue(s('1.2.3-beta', '>1.0.0 || >=1.2.3-a'))
        self.assertFalse(s('2.0.0-alpha', '^1.2.3'))
        self.assertTrue(s('1.2.3-beta', '^1.2.3-alpha'))

    def test_prerelease_minus_zero_bound(self):
        self.assertFalse(s('2.0.0-beta', '1.x >=2.0.0-alpha'))
        self.assertFalse(s('1.3.0-0', '~1.2.3 >=1.3.0-0'))

    def test_big_numbers(self):
        big = '123456789012345678901234567890'
        self.assertTrue(s(f'1.0.{big}', f'>=1.0.{int(big) - 1}'))
        self.assertFalse(s(f'1.0.{big}', f'^1.0.{big}1'))
        self.assertTrue(s('1.0.0-alpha.99999999999999999999', '>1.0.0-alpha.9999999999999999999'))

    def test_huge_numbers_and_carry(self):
        n = '9' * 5000
        self.assertTrue(s(f'1.0.{n}', f'<={n}'))
        self.assertFalse(s(f'1{n}.0.0', f'<={n}'))
        self.assertTrue(s(f'{n}.5.0', f'^{n}.0.1'))
        self.assertTrue(s('1.999.5', '<=1.999'))
        self.assertFalse(s('1.1000.0', '<=1.999'))

    def test_invalid_versions(self):
        for v in ['', '1.2', '1.2.3.4', 'v1.2.3', '=1.2.3', ' 1.2.3', '1.2.3 ', '01.2.3', '1.02.3', '1.2.03',
                  '1.2.3-', '1.2.3-01', '1.2.3-a..b', '1.2.3+', '1.2.3+a..b', '1.2.3-a_b', '1.2.x', '١.2.3', '1.2.3\n']:
            with self.assertRaises(ValueError, msg=repr(v)):
                s(v, '*')

    def test_valid_odd_identifiers(self):
        self.assertTrue(s('1.2.3-0a', '1.2.3-0a'))
        self.assertTrue(s('1.2.3--1', '1.2.3--1'))
        self.assertTrue(s('1.2.3+0001', '1.2.3'))

    def test_invalid_ranges(self):
        for r in ['', '   ', '1.2.3 ||', '|| 1.2.3', '1.2.3 |||| 2.0.0', '1 | 2', '>= 1.2.3', '>=', '==1.2.3',
                  '=>1', '~>1.2', 'v1.2.3', '1.x.3', '*.2', '1.2-beta', '1.2.x-beta', '1.2.3 -', '1 - 2 - 3',
                  '>1 - 2', '1.2.3\n', '1.2.3 <2', '01.2.3', '<>1']:
            with self.assertRaises(ValueError, msg=repr(r)):
                s('1.2.3', r)

    def test_no_short_circuit(self):
        with self.assertRaises(ValueError):
            s('1.2.3', '1.2.3 || bad')
        with self.assertRaises(ValueError):
            s('bad', '*')

    def test_type_error(self):
        with self.assertRaises(TypeError):
            s(None, '*')
        with self.assertRaises(TypeError):
            s('1.2.3', b'*')


unittest.main()
