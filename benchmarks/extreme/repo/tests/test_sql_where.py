import sys, unittest
sys.path.insert(0, "src")
from sql_where import evaluate

class T(unittest.TestCase):
    def test_eq(self): self.assertIs(evaluate('a = 1', {'a': 1}), True)
    def test_and(self): self.assertIs(evaluate("a > 1 AND s = 'x'", {'a': 2, 's': 'y'}), False)
    def test_null(self): self.assertIs(evaluate('a IS NULL', {'a': None}), True)

unittest.main()
