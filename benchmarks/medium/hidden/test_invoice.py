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
    # Findings from breaker runs: exact at any precision and a strict ASCII grammar.
    def test_exact_beyond_28_digits(self):
        from money import to_cents
        self.assertEqual(to_cents('12345678901234567890123456789012.344'), 1234567890123456789012345678901234)
        self.assertEqual(to_cents('0.0050000000000000000000000000000001'), 1)
        self.assertEqual(to_cents('0.0049999999999999999999999999999'), 0)
        self.assertEqual(to_cents('-1234567890123456789012345678901234567890.005'), -123456789012345678901234567890123456789001)
    def test_total_exact_beyond_28_digits(self):
        s = 10 ** 30
        self.assertEqual(total_cents([(str(s) + '.00', 1)], '10'), s * 110)
        sub = 99999999999999999999999999999 * 300 + 297
        self.assertEqual(total_cents([('99999999999999999999999999999.99', 3)], '8.25'), sub + (sub * 825 + 5000) // 10000)
    def test_grammar_rejects(self):
        from money import to_cents
        for bad in ['1_0', ' 1', '1 ', '1e2', '1\n', '', '.', '+', '-', '1.2.3', '--1', 'NaN', 'inf', '\u0661', '1,5']:
            with self.assertRaises(ValueError, msg=repr(bad)):
                to_cents(bad)
    def test_grammar_accepts(self):
        from money import to_cents
        self.assertEqual([to_cents(x) for x in ('.5', '5.', '+1.50', '007')], [50, 500, 150, 700])

unittest.main()
