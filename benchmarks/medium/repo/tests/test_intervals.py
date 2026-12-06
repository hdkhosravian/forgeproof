import sys, unittest
sys.path.insert(0, "src")
from intervals import merge_intervals

class T(unittest.TestCase):
    def test_basic(self): self.assertEqual(merge_intervals([[1, 3], [2, 6], [8, 10]]), [[1, 6], [8, 10]])
    def test_touching(self): self.assertEqual(merge_intervals([[1, 2], [2, 3]]), [[1, 3]])
    def test_unsorted(self): self.assertEqual(merge_intervals([[5, 6], [1, 2]]), [[1, 2], [5, 6]])

unittest.main()
