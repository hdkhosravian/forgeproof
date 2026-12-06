import os, subprocess, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from md_emphasis import render


class H(unittest.TestCase):
    def check(self, table):
        for src, want in table:
            self.assertEqual(render(src), want, repr(src))

    def test_basic_em_strong(self):
        self.check([('*foo bar*', '<em>foo bar</em>'), ('_foo bar_', '<em>foo bar</em>'),
                    ('**foo bar**', '<strong>foo bar</strong>'), ('__foo bar__', '<strong>foo bar</strong>'),
                    ('', ''), ('plain text', 'plain text')])

    def test_html_escaping(self):
        self.check([('a \'b\' & "c" <d>', 'a \'b\' &amp; &quot;c&quot; &lt;d&gt;'),
                    ('&amp; &#42; &copy;', '&amp;amp; &amp;#42; &amp;copy;'),
                    ('*<a href="x">*', '<em>&lt;a href=&quot;x&quot;&gt;</em>')])

    def test_input_not_normalised(self):
        self.check([('  a  \n  b  ', '  a  \n  b  '), ('a\tb\r\n', 'a\tb\r\n'), ('*a*  \nb', '<em>a</em>  \nb')])

    def test_not_left_flanking(self):
        self.check([('a * foo bar*', 'a * foo bar*'), ('* a *', '* a *'), ('*foo bar *', '*foo bar *'),
                    ('_ foo bar_', '_ foo bar_'), ('**foo bar **', '**foo bar **'), ('** foo bar**', '** foo bar**')])

    def test_punctuation_flanking(self):
        self.check([('a*"foo"*', 'a*&quot;foo&quot;*'), ('*(*foo*)*', '<em>(<em>foo</em>)</em>'),
                    ('_(_foo_)_', '<em>(<em>foo</em>)</em>'), ('*(*foo)', '*(*foo)'), ('_(bar)_.', '<em>(bar)</em>.'),
                    ('**a**.', '<strong>a</strong>.'), ('a**"foo"**', 'a**&quot;foo&quot;**')])

    def test_unicode_symbols_are_punctuation(self):
        self.check([('*$*alpha.', '*$*alpha.'), ('*£*bravo.', '*£*bravo.'), ('*€*charlie.', '*€*charlie.'),
                    ('*→*x', '*→*x'), ('x*©*', 'x*©*')])

    def test_unicode_whitespace(self):
        self.check([('*\u00a0a\u00a0*', '*\u00a0a\u00a0*'), ('a\u3000*b*', 'a\u3000<em>b</em>'),
                    ('*\u3000a*', '*\u3000a*'), ('*\va*', '<em>\va</em>'), ('*\u2028a*', '<em>\u2028a</em>'),
                    ('*\x85a\x85*', '<em>\x85a\x85</em>'), ('*\ta*', '*\ta*'), ('*\fa*', '*\fa*'), ('\u00a0_b_\u00a0', '\u00a0<em>b</em>\u00a0')])

    def test_intraword_star_vs_underscore(self):
        self.check([('foo*bar*', 'foo<em>bar</em>'), ('5*6*78', '5<em>6</em>78'), ('foo_bar_', 'foo_bar_'),
                    ('5_6_78', '5_6_78'), ('пристаням_стремятся_', 'пристаням_стремятся_'),
                    ('foo__bar__', 'foo__bar__'), ('foo**bar**', 'foo<strong>bar</strong>'),
                    ('_foo_bar', '_foo_bar'), ('_foo_bar_baz_', '<em>foo_bar_baz</em>'), ('*foo*bar', '<em>foo</em>bar')])

    def test_underscore_with_punctuation_neighbours(self):
        self.check([('foo-_(bar)_', 'foo-<em>(bar)</em>'), ('_foo_.', '<em>foo</em>.'),
                    ('__foo, __bar__, baz__', '<strong>foo, <strong>bar</strong>, baz</strong>'),
                    ('foo-__(bar)__', 'foo-<strong>(bar)</strong>')])

    def test_mismatched_chars(self):
        self.check([('_foo*', '_foo*'), ('*foo_', '*foo_'), ('**foo__', '**foo__'), ('*a _b* c_', '<em>a _b</em> c_')])

    def test_leftover_delimiters(self):
        self.check([('**foo*', '*<em>foo</em>'), ('*foo**', '<em>foo</em>*'), ('***foo*', '**<em>foo</em>'),
                    ('*foo***', '<em>foo</em>**'), ('**foo***', '<strong>foo</strong>*'), ('***foo**', '*<strong>foo</strong>')])

    def test_rule_of_three(self):
        self.check([('*foo**bar**baz*', '<em>foo<strong>bar</strong>baz</em>'), ('*foo**bar*', '<em>foo**bar</em>'),
                    ('*foo**bar***', '<em>foo<strong>bar</strong></em>'), ('*foo**bar**', '*foo<strong>bar</strong>'),
                    ('**foo*bar**', '<strong>foo*bar</strong>'), ('foo***bar***baz', 'foo<em><strong>bar</strong></em>baz')])

    def test_rule_of_three_multiples(self):
        self.check([('foo******bar*********baz', 'foo<strong><strong><strong>bar</strong></strong></strong>***baz'),
                    ('a***b***c', 'a<em><strong>b</strong></em>c'), ('a*b***c*', 'a<em>b</em>*<em>c</em>')])

    def test_triple_nesting_order(self):
        self.check([('***a***', '<em><strong>a</strong></em>'), ('___a___', '<em><strong>a</strong></em>'),
                    ('***a** b*', '<em><strong>a</strong> b</em>'), ('***a* b**', '<strong><em>a</em> b</strong>'),
                    ('*a **b***', '<em>a <strong>b</strong></em>'), ('**a *b***', '<strong>a <em>b</em></strong>')])

    def test_nested_same_char(self):
        self.check([('*foo *bar**', '<em>foo <em>bar</em></em>'), ('**foo **bar baz**', '**foo <strong>bar baz</strong>'),
                    ('*foo *bar baz*', '*foo <em>bar baz</em>'), ('__foo_ bar_', '<em><em>foo</em> bar</em>'),
                    ('**a*b*c**', '<strong>a<em>b</em>c</strong>'), ('*a **b** c*', '<em>a <strong>b</strong> c</em>'),
                    ('****foo****', '<strong><strong>foo</strong></strong>'), ('_____foo_____', '<em><strong><strong>foo</strong></strong></em>')])

    def test_intervening_delimiters_become_literal(self):
        self.check([('*a _b* c_', '<em>a _b</em> c_'), ('**a *b** c*', '<em><em>a <em>b</em></em> c</em>'),
                    ('*a **b* c**', '<em>a <em><em>b</em> c</em></em>')])

    def test_backslash_escapes(self):
        self.check([('\\*a*', '*a*'), ('\\*a\\*', '*a*'), ('\\_a_', '_a_'), ('\\a\\b', '\\a\\b'),
                    ('\\\\*a*', '\\<em>a</em>'), ('a\\', 'a\\'), ('\\\n', '\\\n'), ('\\&\\<\\"', '&amp;&lt;&quot;'),
                    ('\\é', '\\é'), ('\\ ', '\\ ')])

    def test_escaped_char_inside_run(self):
        self.check([('\\***a**', '*<strong>a</strong>'), ('*\\**', '<em>*</em>'), ('**a\\***', '<strong>a*</strong>')])

    def test_flanking_uses_raw_neighbour(self):
        self.check([('\\**a*', '*<em>a</em>'), ('a\\**b*', 'a*<em>b</em>'), ('\\__a_', '_<em>a</em>')])

    def test_code_span_basic(self):
        self.check([('`foo`', '<code>foo</code>'), ('`` foo ` bar ``', '<code>foo ` bar</code>'),
                    ('`a<b>&"c"`', '<code>a&lt;b&gt;&amp;&quot;c&quot;</code>'), ("`'`", "<code>'</code>")])

    def test_code_span_space_stripping(self):
        self.check([('` `` `', '<code>``</code>'), ('`  ``  `', '<code> `` </code>'), ('` a`', '<code> a</code>'),
                    ('`a `', '<code>a </code>'), ('`\u00a0b\u00a0`', '<code>\u00a0b\u00a0</code>'),
                    ('` `', '<code> </code>'), ('`  `', '<code>  </code>'), ('`\ta\t`', '<code>\ta\t</code>')])

    def test_code_span_newlines(self):
        self.check([('`a\nb`', '<code>a b</code>'), ('`\nfoo\n`', '<code>foo</code>'), ('`\n`', '<code> </code>'),
                    ('``\nfoo\nbar  \nbaz\n``', '<code>foo bar   baz</code>')])

    def test_code_span_no_escapes_inside(self):
        self.check([('`a\\`b`', '<code>a\\</code>b`'), ('`*a*`', '<code>*a*</code>'), ('`\\*`', '<code>\\*</code>'),
                    ('``a\\``', '<code>a\\</code>')])

    def test_backtick_string_matching(self):
        self.check([('``foo`', '``foo`'), ('`foo``', '`foo``'), ('`foo``bar``', '`foo<code>bar</code>'),
                    ('```a``b```', '<code>a``b</code>'), ('`a``b`', '<code>a``b</code>'), ('``', '``'),
                    ('` a ``', '` a ``'), ('`a` `b`', '<code>a</code> <code>b</code>')])

    def test_escaped_backtick(self):
        self.check([('\\``a`', '`<code>a</code>'), ('\\`a`', '`a`'), ('`a\\`', '<code>a\\</code>')])

    def test_code_binds_tighter(self):
        self.check([('*a `*` b*', '<em>a <code>*</code> b</em>'), ('*a `b*`', '*a <code>b*</code>'),
                    ('_a `_`_', '<em>a <code>_</code></em>'), ('*`a`*', '<em><code>a</code></em>'),
                    ('**`a`**', '<strong><code>a</code></strong>')])

    def test_flanking_next_to_code_span(self):
        # the raw neighbour of the run is the backtick (punctuation)
        self.check([('a*`b`*', 'a*<code>b</code>*'), ('`a`*b*', '<code>a</code><em>b</em>')])

    def test_openers_bottom_correctness(self):
        self.check([('*a _b _c d_* e', '<em>a _b <em>c d</em></em> e'), ('_a *b* c_', '<em>a <em>b</em> c</em>'),
                    ('*a* b* c *d*', '<em>a</em> b* c <em>d</em>'), ('**a* b *c**', '<em><em>a</em> b <em>c</em></em>')])

    def test_long_runs(self):
        self.assertEqual(render('*' * 7), '*' * 7)
        self.assertEqual(render('a' + '*' * 3 + 'b'), 'a***b')
        self.assertEqual(render('*a*' * 3), '<em>a<strong>a</strong>a</em>')
        self.assertEqual(render('*a* ' * 3), '<em>a</em> ' * 3)

    def test_type_error(self):
        for bad in [None, b'*a*', 3, ['*a*']]:
            with self.assertRaises(TypeError, msg=repr(bad)):
                render(bad)

    def run_slow(self, setup, check):
        # in a child process, so a quadratic implementation fails this test instead of hanging the suite
        code = ("import os, sys, time; sys.path.insert(0, os.environ['SRC']); from md_emphasis import render\n"
                + setup + "\nt = time.time(); out = render(src); took = time.time() - t\n" + check
                + "\nassert took < 5, took\n")
        try:
            done = subprocess.run([sys.executable, '-c', code], env=dict(os.environ), capture_output=True, timeout=20)
        except subprocess.TimeoutExpired:
            self.fail('too slow')
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_pathological_unmatched_openers(self):
        self.run_slow("src = '_a ' * 33000 + 'a* ' * 33000", "assert out == src")

    def test_pathological_mixed(self):
        self.run_slow("n = 30000; src = '**a ' * n + 'b* ' * n",
                      "assert out.count('<em>') == n and out.count('*') == n, out[:200]")

unittest.main()
