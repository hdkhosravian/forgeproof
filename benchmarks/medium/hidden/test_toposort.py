import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from toposort import topo_sort

class H(unittest.TestCase):
    def test_alphabetical_ties(self): self.assertEqual(topo_sort({'c':[],'a':[],'b':[]}), ['a','b','c'])
    def test_dependency_first_then_smallest(self): self.assertEqual(topo_sort({'d':['b'],'b':[],'a':['b'],'c':[]}), ['b','a','c','d'])
    def test_self_dep(self):
        with self.assertRaises(ValueError): topo_sort({'a':['a']})
    def test_long_cycle(self):
        with self.assertRaises(ValueError): topo_sort({'a':['b'],'b':['c'],'c':['a'],'z':[]})
    def test_dep_only_nodes(self): self.assertEqual(topo_sort({'x':['m','k']}), ['k','m','x'])
    def test_no_mutation(self):
        d={'b':['a']}; topo_sort(d); self.assertEqual(d,{'b':['a']})
    def test_empty(self): self.assertEqual(topo_sort({}), [])
    def test_diamond(self): self.assertEqual(topo_sort({'d':['b','c'],'b':['a'],'c':['a']}), ['a','b','c','d'])
    def test_iterable_deps(self): self.assertEqual(topo_sort({'b':('a',),'c':{'b'}}), ['a','b','c'])
    def test_cycle_message(self):
        with self.assertRaisesRegex(ValueError,'cycle'): topo_sort({'a':['b'],'b':['a']})
    def test_ints(self): self.assertEqual(topo_sort({3:[1],2:[1],1:[]}), [1,2,3])

unittest.main()
