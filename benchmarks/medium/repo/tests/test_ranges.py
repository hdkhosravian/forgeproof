import sys, unittest
sys.path.insert(0, "src")
from ranges import satisfies

class T(unittest.TestCase):
    def test_ge_lt(self): self.assertTrue(satisfies('1.10.0', '>=1.9.0 <2.0.0'))
    def test_caret(self): self.assertFalse(satisfies('2.0.0', '^1.2.3'))
    def test_tilde(self): self.assertTrue(satisfies('1.2.9', '~1.2.3'))

unittest.main()
