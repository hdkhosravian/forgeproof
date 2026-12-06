import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from intervals import merge_intervals

class H(unittest.TestCase):
    def test_touching(self): self.assertEqual(merge_intervals([[1,2],[2,3],[3,4]]), [[1,4]])
    def test_unsorted_nested(self): self.assertEqual(merge_intervals([[5,6],[1,10],[2,3]]), [[1,10]])
    def test_empty(self): self.assertEqual(merge_intervals([]), [])
    def test_no_mutation_order(self):
        a=[[5,6],[1,2]]; merge_intervals(a); self.assertEqual(a, [[5,6],[1,2]])
    def test_no_mutation_items(self):
        a=[[1,3],[2,6]]; r=merge_intervals(a); r[0][1]=99; self.assertEqual(a, [[1,3],[2,6]])
    def test_invalid(self):
        with self.assertRaises(ValueError): merge_intervals([[3,1]])
    def test_tuples(self): self.assertEqual(merge_intervals([(1,2),(2,5)]), [[1,5]])
    def test_negative_float(self): self.assertEqual(merge_intervals([[-2.5,-1],[-1,0.5]]), [[-2.5,0.5]])
    def test_disjoint(self): self.assertEqual(merge_intervals([[1,2],[4,5]]), [[1,2],[4,5]])
    def test_point(self): self.assertEqual(merge_intervals([[2,2],[2,2]]), [[2,2]])
    def test_chain_via_max(self): self.assertEqual(merge_intervals([[1,10],[2,3],[4,5],[11,12]]), [[1,10],[11,12]])

unittest.main()
