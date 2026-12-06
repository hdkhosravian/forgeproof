import sys, unittest
sys.path.insert(0, "src")
from money_fmt import format_money

class T(unittest.TestCase):
    def test_grouping(self): self.assertEqual(format_money("1234567.891"), "1,234,567.89")
    def test_negative(self): self.assertEqual(format_money("-1234.5"), "-1,234.50")
    def test_small(self): self.assertEqual(format_money("7"), "7.00")

unittest.main()
