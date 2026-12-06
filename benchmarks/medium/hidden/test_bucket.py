import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from bucket import TokenBucket

class H(unittest.TestCase):
    def mk(self, cap=4, rate=1):
        self.t=[0.0]; return TokenBucket(cap, rate, clock=lambda: self.t[0])
    def test_starts_full(self):
        b=self.mk(); self.assertTrue(b.allow(4)); self.assertFalse(b.allow())
    def test_failed_takes_nothing(self):
        b=self.mk(2); self.assertFalse(b.allow(3)); self.assertTrue(b.allow(2))
    def test_fractional_refill(self):
        b=self.mk(1,1); b.allow(); self.t[0]=0.5; self.assertFalse(b.allow()); self.t[0]=1.0; self.assertTrue(b.allow())
    def test_cap_on_refill(self):
        b=self.mk(2,1); b.allow(2); self.t[0]=100; self.assertTrue(b.allow(2)); self.assertFalse(b.allow())
    def test_backwards_clock(self):
        b=self.mk(2,1); b.allow(2); self.t[0]=5; b.allow(2); self.t[0]=1; self.assertFalse(b.allow()); self.t[0]=6; self.assertTrue(b.allow())
    def test_over_capacity(self):
        b=self.mk(2); self.assertFalse(b.allow(5))
    def test_invalid_n(self):
        b=self.mk()
        for n in (0,-1):
            with self.assertRaises(ValueError): b.allow(n)
    def test_rate_scaling(self):
        b=self.mk(10,2.5); b.allow(10); self.t[0]=2; self.assertTrue(b.allow(5)); self.assertFalse(b.allow())
    def test_float_start_time(self):
        self.t=[1000.75]; b=TokenBucket(1,1,clock=lambda: self.t[0]); b.allow(); self.t[0]=1001.25; self.assertFalse(b.allow()); self.t[0]=1001.75; self.assertTrue(b.allow())
    def test_partial_accumulates(self):
        b=self.mk(3,1); b.allow(3); self.t[0]=0.4; self.assertFalse(b.allow()); self.t[0]=0.8; self.assertFalse(b.allow())
        self.t[0]=1.2; self.assertTrue(b.allow()); self.assertFalse(b.allow()); self.t[0]=2.2; self.assertTrue(b.allow())

unittest.main()
