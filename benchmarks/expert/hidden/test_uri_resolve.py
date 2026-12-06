import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from uri_resolve import resolve

B = 'http://a/b/c/d;p?q'


class H(unittest.TestCase):
    def check(self, table, base=B):
        for ref, want in table:
            self.assertEqual(resolve(base, ref), want, ref)

    def test_rfc_normal(self):
        self.check([('g:h', 'g:h'), ('g', 'http://a/b/c/g'), ('./g', 'http://a/b/c/g'), ('g/', 'http://a/b/c/g/'),
                    ('/g', 'http://a/g'), ('//g', 'http://g'), ('?y', 'http://a/b/c/d;p?y'), ('g?y', 'http://a/b/c/g?y'),
                    ('#s', 'http://a/b/c/d;p?q#s'), ('g#s', 'http://a/b/c/g#s'), ('g?y#s', 'http://a/b/c/g?y#s'),
                    (';x', 'http://a/b/c/;x'), ('g;x', 'http://a/b/c/g;x'), ('g;x?y#s', 'http://a/b/c/g;x?y#s'),
                    ('', 'http://a/b/c/d;p?q')])

    def test_rfc_dots(self):
        self.check([('.', 'http://a/b/c/'), ('./', 'http://a/b/c/'), ('..', 'http://a/b/'), ('../', 'http://a/b/'),
                    ('../g', 'http://a/b/g'), ('../..', 'http://a/'), ('../../', 'http://a/'), ('../../g', 'http://a/g')])

    def test_rfc_abnormal_above_root(self):
        self.check([('../../../g', 'http://a/g'), ('../../../../g', 'http://a/g'), ('/./g', 'http://a/g'),
                    ('/../g', 'http://a/g')])

    def test_rfc_dot_like_segments(self):
        self.check([('g.', 'http://a/b/c/g.'), ('.g', 'http://a/b/c/.g'), ('g..', 'http://a/b/c/g..'),
                    ('..g', 'http://a/b/c/..g'), ('./../g', 'http://a/b/g'), ('./g/.', 'http://a/b/c/g/'),
                    ('g/./h', 'http://a/b/c/g/h'), ('g/../h', 'http://a/b/c/h'), ('g;x=1/./y', 'http://a/b/c/g;x=1/y'),
                    ('g;x=1/../y', 'http://a/b/c/y')])

    def test_dots_in_query_and_fragment_untouched(self):
        self.check([('g?y/./x', 'http://a/b/c/g?y/./x'), ('g?y/../x', 'http://a/b/c/g?y/../x'),
                    ('g#s/./x', 'http://a/b/c/g#s/./x'), ('g#s/../x', 'http://a/b/c/g#s/../x')])

    def test_strict_same_scheme(self):
        self.assertEqual(resolve(B, 'http:g'), 'http:g')
        self.assertEqual(resolve(B, 'HTTP:g'), 'HTTP:g')

    def test_reference_with_scheme_gets_dot_removal(self):
        self.assertEqual(resolve(B, 'ftp://x/a/./b/../c'), 'ftp://x/a/c')
        self.assertEqual(resolve(B, 'urn:a/../b'), 'urn:/b')

    def test_network_path_reference(self):
        self.assertEqual(resolve(B, '//h/a/../b?z#f'), 'http://h/b?z#f')
        self.assertEqual(resolve(B, '//'), 'http://')
        self.assertEqual(resolve(B, '//h'), 'http://h')

    def test_empty_query_and_fragment_kept(self):
        self.assertEqual(resolve('http://a/b?q#f', '?'), 'http://a/b?')
        self.assertEqual(resolve('http://a/b?q#f', '#'), 'http://a/b?q#')
        self.assertEqual(resolve('http://a/b?#f', ''), 'http://a/b?')
        self.assertEqual(resolve('http://a/b', 'c?#'), 'http://a/c?#')
        self.assertEqual(resolve('http://a/b', ''), 'http://a/b')

    def test_base_fragment_ignored(self):
        self.assertEqual(resolve('http://a/b#frag', ''), 'http://a/b')
        self.assertEqual(resolve('http://a/b#frag', 'c'), 'http://a/c')

    def test_authority_with_empty_path(self):
        self.assertEqual(resolve('http://a', 'b'), 'http://a/b')
        self.assertEqual(resolve('http://a', '?y'), 'http://a?y')
        self.assertEqual(resolve('http://a', '..'), 'http://a/')
        self.assertEqual(resolve('http://a?q', ''), 'http://a?q')
        self.assertEqual(resolve('http://', 'x'), 'http:///x')

    def test_no_authority_bases(self):
        self.assertEqual(resolve('foo:', 'a/..'), 'foo:/')
        self.assertEqual(resolve('mailto:x@y', 'z'), 'mailto:z')
        self.assertEqual(resolve('foo:a/b/c', '../d'), 'foo:a/d')
        self.assertEqual(resolve('foo:a/b', '../../../d'), 'foo:/d')
        self.assertEqual(resolve('x:/b', '..//a'), 'x://a')

    def test_base_path_not_cleaned_for_empty_reference(self):
        self.assertEqual(resolve('http://a/b/../c/./d', ''), 'http://a/b/../c/./d')
        self.assertEqual(resolve('http://a/b/../c/./d', '?x'), 'http://a/b/../c/./d?x')

    def test_merge_uses_unclean_base_directory(self):
        self.assertEqual(resolve('http://a/b/../c/d', 'e'), 'http://a/c/e')

    def test_double_slashes_and_empty_segments(self):
        self.assertEqual(resolve(B, 'g//h/../i'), 'http://a/b/c/g//i')
        self.assertEqual(resolve('http://a/b//c', '..'), 'http://a/b/')
        self.assertEqual(resolve('http://a/b/c', '/a//../b'), 'http://a/a/b')

    def test_no_normalisation(self):
        self.assertEqual(resolve('HTTP://A:80/%7e/x', 'y%2F%zz'), 'HTTP://A:80/%7e/y%2F%zz')
        self.assertEqual(resolve(B, '%2E%2E/g'), 'http://a/b/c/%2E%2E/g')
        self.assertEqual(resolve(B, 'a b/é?ü#\n'), 'http://a/b/c/a b/é?ü#\n')

    def test_scheme_detection(self):
        self.assertEqual(resolve(B, './1a:b'), 'http://a/b/c/1a:b')
        self.assertEqual(resolve(B, ':x'), 'http://a/b/c/:x')
        self.assertEqual(resolve(B, 'a+b-c.d:e'), 'a+b-c.d:e')
        self.assertEqual(resolve(B, 'g?a:b'), 'http://a/b/c/g?a:b')
        self.assertEqual(resolve(B, '/x:y'), 'http://a/x:y')

    def test_fragment_with_hash_and_query_with_question(self):
        self.assertEqual(resolve(B, 'g?a?b#c#d'), 'http://a/b/c/g?a?b#c#d')
        self.assertEqual(resolve(B, '#a?b'), 'http://a/b/c/d;p?q#a?b')

    def test_base_errors(self):
        for base in ['', 'a/b', '/a', '//a/b', '?q', '#f', ':x', '1a:b', 'a b:c', 'é:x', '-a:b']:
            with self.assertRaises(ValueError, msg=repr(base)):
                resolve(base, 'g')

    def test_reference_scheme_errors(self):
        for ref in ['1a:b', 'a b:c', 'é:x', '+a:b', 'a_b:c']:
            with self.assertRaises(ValueError, msg=repr(ref)):
                resolve(B, ref)

    def test_both_checked(self):
        with self.assertRaises(ValueError):
            resolve('a/b', 'http://x/')

    def test_type_errors(self):
        with self.assertRaises(TypeError):
            resolve(None, 'g')
        with self.assertRaises(TypeError):
            resolve(B, b'g')


unittest.main()
