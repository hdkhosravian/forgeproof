import sys, unittest
sys.path.insert(0, "src")
from bignum import add, sub, mul, cmp

class T(unittest.TestCase):
    def test_add_sub(self): self.assertEqual(add("1.5", "2.25"), "3.75"); self.assertEqual(sub("10", "0.5"), "9.5")
    def test_mul(self): self.assertEqual(mul("12.5", "0.4"), "5"); self.assertEqual(mul("-3", "7"), "-21")
    def test_cmp(self): self.assertEqual(cmp("10", "9"), 1); self.assertEqual(cmp("1.0", "1"), 0); self.assertEqual(cmp("-1", "-0.5"), -1)

unittest.main()
