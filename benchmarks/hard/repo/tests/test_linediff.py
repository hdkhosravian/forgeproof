import sys, unittest
sys.path.insert(0, "src")
from linediff import diff_lines, apply_diff, unified

class T(unittest.TestCase):
    def test_diff_replace(self):
        self.assertEqual(diff_lines(["a", "b", "c"], ["a", "x", "c"]),
                         [("=", "a"), ("-", "b"), ("+", "x"), ("=", "c")])
    def test_apply(self): self.assertEqual(apply_diff(["a", "b"], [("=", "a"), ("-", "b"), ("+", "c")]), ["a", "c"])
    def test_unified(self): self.assertEqual(unified(["a"], ["b"]), ["@@ -1,1 +1,1 @@", "-a", "+b"])

unittest.main()
