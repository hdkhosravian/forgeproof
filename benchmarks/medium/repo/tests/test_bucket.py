import sys, unittest
sys.path.insert(0, "src")
from bucket import TokenBucket

class T(unittest.TestCase):
    def test_full(self):
        b = TokenBucket(2, 1, clock=lambda: 0); self.assertTrue(b.allow()); self.assertTrue(b.allow()); self.assertFalse(b.allow())
    def test_refill(self):
        t = [0]; b = TokenBucket(1, 1, clock=lambda: t[0]); b.allow(); t[0] = 1; self.assertTrue(b.allow())
    def test_failed_takes_nothing(self):
        b = TokenBucket(2, 1, clock=lambda: 0); self.assertFalse(b.allow(3)); self.assertTrue(b.allow(2))

unittest.main()
