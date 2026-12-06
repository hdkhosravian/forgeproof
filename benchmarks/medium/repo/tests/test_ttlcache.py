import sys, unittest
sys.path.insert(0, "src")
from ttlcache import TTLCache

class T(unittest.TestCase):
    def test_lru(self):
        c = TTLCache(2, 100, clock=lambda: 0); c.put('a', 1); c.put('b', 2); c.get('a'); c.put('c', 3)
        self.assertEqual((c.get('a'), c.get('b'), c.get('c')), (1, None, 3))
    def test_ttl(self):
        t = [0]; c = TTLCache(2, 10, clock=lambda: t[0]); c.put('a', 1); t[0] = 10
        self.assertIsNone(c.get('a'))
    def test_len(self):
        t = [0]; c = TTLCache(2, 10, clock=lambda: t[0]); c.put('a', 1); t[0] = 11
        self.assertEqual(len(c), 0)

unittest.main()
