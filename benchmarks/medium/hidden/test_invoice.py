import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from invoice import total_cents

class H(unittest.TestCase):
    def test_tax_half_up(self): self.assertEqual(total_cents([('0.10',1)],'5'), 11)
    def test_float_trap_price(self): self.assertEqual(total_cents([('2.675',1)],'0'), 268)
    def test_tax_string(self): self.assertEqual(total_cents([('100.00',1)],'8.25'), 10825)
    def test_tax_exact_half(self): self.assertEqual(total_cents([('0.50',1)],'1'), 51)
    def test_qty(self): self.assertEqual(total_cents([('0.01',3),('1.005',2)],'0'), 3+202)
    def test_empty(self): self.assertEqual(total_cents([],'10'), 0)
    def test_big(self): self.assertEqual(total_cents([('999999999.99',3)],'0'), 299999999997)
    def test_tax_rounding_boundary(self): self.assertEqual(total_cents([('0.15',1)],'10'), 17)
    def test_zero_tax_int(self): self.assertEqual(total_cents([('1.00',1)],0), 100)
    def test_negative_credit(self): self.assertEqual(total_cents([('-0.005',1)],'0'), -1)
    def test_many_lines(self): self.assertEqual(total_cents([('19.99',3),('5.01',2)],'7.5'), 6999+525)

unittest.main()
