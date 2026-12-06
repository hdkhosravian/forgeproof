import ast, os, sys, unittest
SRC = os.environ["SRC"]
sys.path.insert(0, SRC)
from globmatch import glob_match


class H(unittest.TestCase):
    def y(self, p, s): self.assertIs(glob_match(p, s), True, (p, s))
    def n(self, p, s): self.assertIs(glob_match(p, s), False, (p, s))
    def bad(self, p, s="a"):
        with self.assertRaises(ValueError, msg=(p, s)): glob_match(p, s)

    def test_star(self):
        self.y('*.py', 'a.py'); self.y('src/*.py', 'src/a.py'); self.n('src/*.py', 'src/x/a.py')
        self.y('a*b', 'ab'); self.y('a*b', 'axxb'); self.n('a*b', 'a/b')
        self.y('a/*', 'a/b'); self.n('a/*', 'a/b/c'); self.n('a/*', 'a')
        self.y('/*', 'a'); self.n('/*', 'a/b'); self.y('*', 'a/b')
        self.y('a/*/c', 'a/b/c'); self.n('a/*/c', 'a/c'); self.y('*a*', 'xxaxx'); self.n('*a*', 'xxx')

    def test_question(self):
        self.y('a?c', 'abc'); self.n('a?c', 'a/c'); self.n('a?c', 'ac'); self.n('a?c', 'abbc')
        self.y('??', 'ab'); self.n('??', 'a'); self.y('?', 'é'); self.n('a/?', 'a/bc')

    def test_class_basic(self):
        self.y('[abc]x', 'bx'); self.n('[abc]x', 'dx'); self.y('[a-z]x', 'qx'); self.n('[a-z]x', 'Qx')
        self.y('[!abc]x', 'dx'); self.n('[!abc]x', 'ax'); self.n('[!abc]x', 'x')
        self.y('x[0-9][0-9]', 'x42'); self.n('x[0-9][0-9]', 'x4'); self.y('[a-cx-z]', 'y'); self.n('[a-cx-z]', 'm')
        self.y('[a-a]', 'a'); self.y('[!a-c]', 'd'); self.n('[!a-c]', 'b')

    def test_class_special_members(self):
        self.y('[]a]', ']'); self.y('[]a]', 'a'); self.n('[]a]', 'b')
        self.n('[!]a]', ']'); self.n('[!]a]', 'a'); self.y('[!]a]', 'b')
        self.y('[]]', ']'); self.y('[a]]', 'a]'); self.n('[a]]', 'a')
        self.y('[^a]', '^'); self.y('[^a]', 'a'); self.n('[^a]', 'b')
        self.y('[a!]', '!'); self.y('[a!]', 'a'); self.n('[a!]', 'b')
        self.y('[a-]', '-'); self.y('[a-]', 'a'); self.n('[a-]', 'b')
        self.y('[-a]', '-'); self.n('[-a]', 'b'); self.n('[a-c]', '-'); self.y('[a-c]', 'b')

    def test_class_escape_and_slash(self):
        self.y(r'[\]]', ']'); self.n(r'[\]]', 'a')
        self.y(r'[a\-c]', '-'); self.y(r'[a\-c]', 'a'); self.y(r'[a\-c]', 'c'); self.n(r'[a\-c]', 'b')
        self.y(r'[\\]', '\\'); self.y(r'[\!a]', '!'); self.n(r'[\!a]', 'b')
        self.n('a[!x]b', 'a/b'); self.y('a[!x]b', 'aqb'); self.n('a[!x]b', 'axb')

    def test_doublestar_zero_or_more(self):
        self.y('a/**/b', 'a/b'); self.y('a/**/b', 'a/x/b'); self.y('a/**/b', 'a/x/y/b')
        self.n('a/**/b', 'a/b/c'); self.n('a/**/b', 'x/a/b'); self.n('a/**/b', 'a/x')
        self.y('a/**/**/b', 'a/b'); self.y('a/**/**/b', 'a/p/q/b'); self.y('a/**/b/**/c', 'a/b/c')
        self.y('a/**/b/**/c', 'a/x/b/y/z/c'); self.n('a/**/b/**/c', 'a/x/c')

    def test_doublestar_edges(self):
        self.y('**/foo', 'foo'); self.y('**/foo', 'a/b/foo'); self.n('**/foo', 'foo/a')
        self.y('**/foo/bar', 'foo/bar'); self.y('**/foo/bar', 'x/y/foo/bar'); self.n('**/foo/bar', 'x/foo/baz')
        self.y('a/**', 'a'); self.y('a/**', 'a/b'); self.y('a/**', 'a/b/c'); self.n('a/**', 'b/a')
        self.y('**', 'a'); self.y('**', 'a/b/c'); self.y('/**', 'x/y'); self.y('/**', 'x')
        self.y('**/*.py', 'a.py'); self.y('**/*.py', 'a/b/c.py'); self.n('**/*.py', 'a/b/c.pyc')

    def test_doublestar_not_whole_segment(self):
        self.n('a**b', 'a/b'); self.y('a**b', 'axxb'); self.n('a**b', 'a/x/b')
        self.n('/**b', 'x/ab'); self.y('/**b', 'xab'); self.n('src/a**', 'src/a/b'); self.y('src/a**', 'src/abc')
        self.y('x/**y/z', 'x/y/z'); self.n('x/**y/z', 'x/a/y/z'); self.y('x/**y/z', 'x/ay/z')
        self.y(r'\*\*', '**'); self.n(r'\*\*', 'a'); self.n(r'x/\*\*/y', 'x/a/y'); self.y(r'x/\*\*/y', 'x/**/y')
        self.n(r'x/\*\*/y', 'x/y')

    def test_unanchored_basename(self):
        self.y('foo', 'foo'); self.y('foo', 'a/foo'); self.y('foo', 'a/b/foo'); self.n('foo', 'foo/a')
        self.n('foo', 'afoo'); self.n('foo', 'foo2'); self.y('*.log', 'a/b/c.log'); self.n('*.log', 'a.log/b')
        self.y('foo', 'a/foo/'); self.y('?o?', 'x/y/foo'); self.n('a?', 'b/a')

    def test_slash_anchors(self):
        self.y('a/b', 'a/b'); self.n('a/b', 'x/a/b'); self.n('a/b', 'a/b/c'); self.n('a/b', 'b')
        self.y('/foo', 'foo'); self.n('/foo', 'x/foo'); self.n('/foo', 'foo/a')
        self.y('/a/b', 'a/b'); self.n('/a/b', 'x/a/b'); self.y('a/b/', 'a/b/'); self.n('a/b/', 'x/a/b/')
        self.y('/foo/', 'foo/'); self.n('/foo/', 'x/foo/'); self.n('/foo/', 'foo')

    def test_trailing_slash_dir_only(self):
        self.y('build/', 'build/'); self.n('build/', 'build'); self.y('build/', 'src/build/')
        self.n('build/', 'src/build'); self.n('build/', 'build/x.o'); self.n('build/', 'build/x/')
        self.y('src/build/', 'src/build/'); self.n('src/build/', 'a/src/build/'); self.n('src/build/', 'src/build')
        self.y('*/', 'a/'); self.n('*/', 'a'); self.y('*.d/', 'x/y.d/'); self.n('*.d/', 'x/y.d')
        self.y('a/**/', 'a/b/'); self.n('a/**/', 'a/b'); self.y('a/**/', 'a/'); self.y('**/', 'x/y/'); self.n('**/', 'x')

    def test_no_slash_matches_files_and_dirs(self):
        self.y('build', 'build/'); self.y('build', 'build'); self.y('*.d', 'x/y.d/'); self.y('a/b', 'a/b/')
        self.y('a/*', 'a/b/'); self.n('a', 'a/b/'); self.n('a/*', 'a/b/c/'); self.y('a/**/b', 'a/x/b/')
        self.y('/foo', 'foo/'); self.n('/foo', 'x/foo/')

    def test_escapes(self):
        self.y(r'\*', '*'); self.n(r'\*', 'a'); self.y(r'\?', '?'); self.n(r'\?', 'a')
        self.y(r'\[a]', '[a]'); self.n(r'\[a]', 'a'); self.y('a\\\\b', 'a\\b'); self.y(r'\a', 'a')
        self.y(r'\*.txt', '*.txt'); self.n(r'\*.txt', 'a.txt'); self.y(r'\!', '!'); self.y('a\\\\', 'a\\')
        self.y(r'a/\*', 'a/*'); self.n(r'a/\*', 'a/b'); self.y(r'\*/b', '*/b'); self.n(r'\*/b', 'x/b')

    def test_literal_metacharacters(self):
        self.y('a.b', 'a.b'); self.n('a.b', 'axb'); self.y('a+b', 'a+b'); self.n('a+b', 'aab')
        self.y('(a)', '(a)'); self.n('(a)', 'a'); self.y('{a,b}', '{a,b}'); self.n('{a,b}', 'a')
        self.y('a|b', 'a|b'); self.n('a|b', 'a'); self.y('^a$', '^a$'); self.n('^a$', 'a')
        self.y('a]b', 'a]b'); self.y(']', ']'); self.y('a b', 'a b'); self.y('x#y', 'x#y'); self.y('a-b', 'a-b')
        self.y('a/b.c', 'a/b.c'); self.n('a/b.c', 'a/bxc'); self.y('*.[ch]', 'dir/x.c')

    def test_case_and_whole_path(self):
        self.n('README', 'readme'); self.n('a/B', 'a/b'); self.n('[A-Z]', 'a'); self.n('[a-z]', 'A'); self.n('*.TXT', 'a.txt')
        self.n('a', 'ab'); self.n('b', 'ab'); self.n('a/b', 'a/bc'); self.n('a/b', 'za/b'); self.n('*.py', 'x.pyc')
        self.n('a', 'a/b'); self.n('/a/b', 'a'); self.y('*', '.git'); self.y('?', '.'); self.y('*', '..'); self.y('a/*', 'a/.hidden')

    def test_unterminated_class(self):
        for p in ('[', '[abc', 'a/[', '[!', '[]', '[!]', '[]a', 'x[a-', 'a[/]b', '[a/b]', 'ab[c-', '/[', '[/', '[a]/[b'):
            self.bad(p)
        self.bad('zzz/[', 'a'); self.bad('[abc', 'x/y/z'); self.bad('a/b/c/[x', 'q'); self.bad('foo/[a', 'foo/')
        self.bad('**/[a'); self.bad('x/\\')

    def test_other_bad_patterns(self):
        for p in ('\\', 'a\\', 'a/b\\', '[a\\', 'a\\/b', 'x/\\/', '[z-a]', 'a/[9-0]', '', '/', '//', 'a//b', '//a', 'a//', '/a//b'):
            self.bad(p)
        self.bad('b\\', 'a/b/c'); self.bad('a/b/\\', 'zzz'); self.bad('a//b', 'a/b')
        self.y('a\\\\', 'a\\'); self.y('/a/', 'a/')  # escaped backslash is fine

    def test_path_validation(self):
        for s in ('', '/', '/a', 'a//b', '//', 'a/b//', '//a/b'):
            self.bad('*', s)
        self.y('*', 'a/'); self.y('a/', 'a/'); self.y('**', 'a/b/')

    def test_no_forbidden_imports(self):
        with open(os.path.join(SRC, 'globmatch.py'), encoding='utf-8') as f:
            tree = ast.parse(f.read())
        banned = {'fnmatch', 'glob', 'pathlib', 'PurePath', 'PurePosixPath', 'PureWindowsPath', 'Path'}
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import): names = [a.name.split('.')[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom): names = [(node.module or '').split('.')[0]] + [a.name for a in node.names]
            elif isinstance(node, ast.Name): names = [node.id]
            elif isinstance(node, ast.Attribute): names = [node.attr]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in banned: names = [node.value]
            for nm in names:
                self.assertNotIn(nm, banned, 'forbidden stdlib matcher used')
                self.assertNotIn(nm, ('fnmatchcase', 'importlib', '__import__'))

    def test_no_exponential_blowup(self):
        self.n('*a' * 7 + 'b', 'a' * 36)
        self.y('*a' * 7 + '*b', 'a' * 20 + 'b')
        self.n('a/**/' * 6 + 'b', '/'.join(['a'] * 40 + ['c']))
        self.y('**/a' * 5 + '/b', '/'.join(['a'] * 40 + ['b']))
        self.n('/**/a' * 6 + '/b', '/'.join(['a'] * 60))


unittest.main()
