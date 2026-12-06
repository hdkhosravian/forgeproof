import sys, unittest
sys.path.insert(0, "src")
from calc import evaluate

class T(unittest.TestCase):
    def test_precedence(self): self.assertEqual(evaluate('1 + 2 * 3'), 7); self.assertEqual(evaluate('(1+2)*3'), 9)
    def test_division_float(self): self.assertEqual(evaluate('7 / 2'), 3.5)
    def test_functions(self): self.assertEqual(evaluate('max(1, 2, 3) + abs(-4)'), 7)

unittest.main()
