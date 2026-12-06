import sys, unittest
sys.path.insert(0, "src")
from invoice import total_cents

class T(unittest.TestCase):
    def test_simple(self): self.assertEqual(total_cents([('10.00', 2)], '10'), 2200)
    def test_half(self): self.assertEqual(total_cents([('2.675', 1)], '0'), 268)
    def test_round_up(self): self.assertEqual(total_cents([('0.10', 1)], '5'), 11)

unittest.main()
