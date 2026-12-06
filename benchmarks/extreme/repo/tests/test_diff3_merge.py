import sys, unittest
sys.path.insert(0, "src")
from diff3_merge import merge

class T(unittest.TestCase):
    def test_identical(self): self.assertEqual(merge('a\nb\n', 'a\nb\n', 'a\nb\n'), ('a\nb\n', False))
    def test_ours_only(self): self.assertEqual(merge('a\nb\n', 'a\nB\n', 'a\nb\n'), ('a\nB\n', False))
    def test_both_far_apart(self): self.assertEqual(merge('a\nb\nc\n', 'A\nb\nc\n', 'a\nb\nC\n'), ('A\nb\nC\n', False))

unittest.main()
