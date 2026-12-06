import sys, unittest
sys.path.insert(0, "src")
from patch_apply import apply_patch

class T(unittest.TestCase):
    def test_replace_line(self): self.assertEqual(apply_patch("a\nb\nc\n", "@@ -2 +2 @@\n-b\n+B\n"), "a\nB\nc\n")
    def test_add_line_with_context(self): self.assertEqual(apply_patch("a\nb\n", "@@ -1,2 +1,3 @@\n a\n+x\n b\n"), "a\nx\nb\n")
    def test_with_file_header(self): self.assertEqual(apply_patch("a\n", "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+z\n"), "z\n")

unittest.main()
