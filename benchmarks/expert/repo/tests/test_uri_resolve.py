import sys, unittest
sys.path.insert(0, "src")
from uri_resolve import resolve

class T(unittest.TestCase):
    def test_sibling(self): self.assertEqual(resolve('http://a/b/c/d;p?q', 'g'), 'http://a/b/c/g')
    def test_absolute_path(self): self.assertEqual(resolve('http://a/b/c/d;p?q', '/g'), 'http://a/g')
    def test_parent(self): self.assertEqual(resolve('http://a/b/c/d;p?q', '../g'), 'http://a/b/g')

unittest.main()
