import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from ttlcache import TTLCache

class H(unittest.TestCase):
    def mk(self, cap=2, ttl=10):
        self.t=[0]; return TTLCache(cap, ttl, clock=lambda: self.t[0])
    def test_get_refreshes_recency(self):
        c=self.mk(); c.put('a',1); c.put('b',2); c.get('a'); c.put('c',3)
        self.assertEqual((c.get('a'),c.get('b'),c.get('c')),(1,None,3))
    def test_update_refreshes_recency(self):
        c=self.mk(); c.put('a',1); c.put('b',2); c.put('a',9); c.put('c',3)
        self.assertEqual((c.get('a'),c.get('b')),(9,None))
    def test_update_restarts_age(self):
        c=self.mk(); c.put('a',1); self.t[0]=8; c.put('a',2); self.t[0]=15
        self.assertEqual(c.get('a'),2)
    def test_get_does_not_restart_age(self):
        c=self.mk(); c.put('a',1); self.t[0]=6; c.get('a'); self.t[0]=10
        self.assertIsNone(c.get('a'))
    def test_expiry_boundary(self):
        c=self.mk(); c.put('a',1); self.t[0]=9.99; self.assertEqual(c.get('a'),1); self.t[0]=10; self.assertIsNone(c.get('a'))
    def test_len_counts_live_only(self):
        c=self.mk(3); c.put('a',1); self.t[0]=5; c.put('b',2); self.t[0]=11; self.assertEqual(len(c),1)
    def test_expired_not_evicting_live(self):
        c=self.mk(2); c.put('a',1); self.t[0]=11; c.put('b',2); c.put('c',3)
        self.assertEqual((c.get('b'),c.get('c')),(2,3))
    def test_capacity_invalid(self):
        with self.assertRaises(ValueError): TTLCache(0, 5)
    def test_default(self):
        c=self.mk(); self.assertEqual(c.get('x','d'),'d')
    def test_capacity_one(self):
        c=self.mk(1); c.put('a',1); c.put('b',2); self.assertEqual((c.get('a'),c.get('b'),len(c)),(None,2,1))
    def test_falsy_values(self):
        c=self.mk(); c.put('a',0); self.assertEqual(c.get('a','d'),0)

unittest.main()
