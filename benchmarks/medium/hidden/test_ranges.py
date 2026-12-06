import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from ranges import satisfies

class H(unittest.TestCase):
    def test_numeric_not_text(self): self.assertTrue(satisfies('1.10.0','>=1.9.0'))
    def test_caret_major(self): self.assertTrue(satisfies('1.9.9','^1.2.3')); self.assertFalse(satisfies('2.0.0','^1.2.3')); self.assertFalse(satisfies('1.2.2','^1.2.3'))
    def test_caret_zero_minor(self): self.assertTrue(satisfies('0.2.9','^0.2.3')); self.assertFalse(satisfies('0.3.0','^0.2.3'))
    def test_caret_zero_zero(self): self.assertTrue(satisfies('0.0.3','^0.0.3')); self.assertFalse(satisfies('0.0.4','^0.0.3'))
    def test_tilde(self): self.assertTrue(satisfies('1.2.99','~1.2.3')); self.assertFalse(satisfies('1.3.0','~1.2.3'))
    def test_bare_is_equal(self): self.assertTrue(satisfies('1.2.3','1.2.3')); self.assertFalse(satisfies('1.2.4','1.2.3'))
    def test_star(self): self.assertTrue(satisfies('9.9.9','*'))
    def test_all_comparators(self): self.assertFalse(satisfies('2.5.0','>=1.0.0 <2.0.0 >1.5.0'))
    def test_exclusive_inclusive(self): self.assertFalse(satisfies('1.0.0','>1.0.0')); self.assertTrue(satisfies('1.0.0','<=1.0.0')); self.assertTrue(satisfies('1.0.0','=1.0.0'))
    def test_bad_version(self):
        for bad in ('1.2','a.b.c','1.2.3.4',''):
            with self.assertRaises(ValueError): satisfies(bad,'*')
    def test_bad_range(self):
        for bad in ('','>=1.x.0','^1','~'):
            with self.assertRaises(ValueError): satisfies('1.0.0',bad)
    def test_lt_numeric(self): self.assertTrue(satisfies('1.9.0','<1.10.0'))
    def test_malformed_after_failing_comparator(self):
        with self.assertRaises(ValueError): satisfies('1.2.3', '~10.5.1 >3.11')

unittest.main()
