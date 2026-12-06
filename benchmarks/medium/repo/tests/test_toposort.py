import sys, unittest
sys.path.insert(0, "src")
from toposort import topo_sort

class T(unittest.TestCase):
    def test_order(self): self.assertEqual(topo_sort({'b': ['a'], 'a': []}), ['a', 'b'])
    def test_dep_only(self): self.assertEqual(topo_sort({'b': ['a']}), ['a', 'b'])
    def test_cycle(self):
        with self.assertRaises(ValueError): topo_sort({'a': ['b'], 'b': ['a']})

unittest.main()
