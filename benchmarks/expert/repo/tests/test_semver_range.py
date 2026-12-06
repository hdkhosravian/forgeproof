import sys, unittest
sys.path.insert(0, "src")
from semver_range import satisfies

class T(unittest.TestCase):
    def test_exact(self): self.assertTrue(satisfies('1.2.3', '1.2.3'))
    def test_caret(self): self.assertTrue(satisfies('1.4.0', '^1.2.3'))
    def test_or(self): self.assertFalse(satisfies('3.0.0', '1.x || 2.x'))

unittest.main()
