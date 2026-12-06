import sys, unittest
sys.path.insert(0, "src")
from globmatch import glob_match

class T(unittest.TestCase):
    def test_star(self):
        self.assertTrue(glob_match('*.py', 'pkg/mod/a.py'))
        self.assertFalse(glob_match('src/*.py', 'src/x/a.py'))
    def test_doublestar(self): self.assertTrue(glob_match('a/**/c', 'a/b/c'))
    def test_dir_only(self):
        self.assertTrue(glob_match('build/', 'src/build/'))
        self.assertFalse(glob_match('build/', 'build'))

unittest.main()
