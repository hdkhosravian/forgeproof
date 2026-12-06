import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from patch_apply import apply_patch as P

NL = "\\ No newline at end of file\n"


class H(unittest.TestCase):
    def bad(self, original, diff):
        with self.assertRaises(ValueError):
            P(original, diff)

    def test_basic_replace_and_counts_default(self):
        self.assertEqual(P("a\nb\nc\n", "@@ -2 +2 @@\n-b\n+B\n"), "a\nB\nc\n")
        self.assertEqual(P("a\nb\nc\n", "@@ -2,1 +2,2 @@\n-b\n+B\n+C\n"), "a\nB\nC\nc\n")
        self.assertEqual(P("a\nb\nc\n", "@@ -1,3 +1 @@\n a\n-b\n-c\n"), "a\n")

    def test_header_optional_and_trailing_text(self):
        d = "@@ -1,2 +1,2 @@ def f():\n a\n-b\n+B\n"
        self.assertEqual(P("a\nb\n", d), "a\nB\n")
        self.assertEqual(P("a\nb\n", "--- a/x.py\t2024\n+++ b/x.py\n" + d), "a\nB\n")
        self.bad("a\nb\n", "--- a/x.py\n" + d)
        self.bad("a\nb\n", "+++ b/x.py\n" + d)

    def test_multiple_hunks_against_original_positions(self):
        old = "".join(f"{i}\n" for i in range(1, 11))
        d = "@@ -2 +2 @@\n-2\n+two\n@@ -5,0 +6,2 @@\n+x\n+y\n@@ -9,2 +11 @@\n-9\n-10\n+end\n"
        self.assertEqual(P(old, d), "1\ntwo\n3\n4\n5\nx\ny\n6\n7\n8\nend\n")

    def test_offset_search_order(self):
        self.assertEqual(P("q\na\nq\na\nq\n", "@@ -3 +3 @@\n-a\n+B\n"), "q\na\nq\nB\nq\n")
        self.assertEqual(P("q\na\nq\nq\na\n", "@@ -3 +3 @@\n-a\n+B\n"), "q\nB\nq\nq\na\n")
        self.assertEqual(P("a\na\na\n", "@@ -2 +2 @@\n-a\n+B\n"), "a\nB\na\n")

    def test_offset_shift_many_lines(self):
        body = "".join(f"l{i}\n" for i in range(30))
        d = "@@ -3,3 +3,3 @@\n l2\n-l3\n+L3\n l4\n@@ -20,2 +20,2 @@\n-l19\n+L19\n l20\n"
        want = body.replace("l3\n", "L3\n").replace("l19\n", "L19\n")
        self.assertEqual(P("pre\n" * 7 + body, d), "pre\n" * 7 + want)
        self.assertEqual(P(body[len("l0\nl1\n"):], d), want[len("l0\nl1\n"):])

    def test_later_hunk_cannot_move_before_previous(self):
        self.assertEqual(P("a\nb\na\nb\n", "@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -3 +3 @@\n-a\n+A\n"), "a\nB\nA\nb\n")
        self.bad("b\na\n", "@@ -2 +2 @@\n-a\n+A\n@@ -2 +2 @@\n-b\n+B\n")

    def test_out_of_order_or_overlapping_rejected(self):
        self.bad("a\nb\nc\n", "@@ -3 +3 @@\n-c\n+C\n@@ -1 +1 @@\n-a\n+A\n")
        self.bad("a\nb\nc\n", "@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -2 +2 @@\n-b\n+X\n")

    def test_pure_insertions(self):
        self.assertEqual(P("a\nb\n", "@@ -0,0 +1 @@\n+s\n"), "s\na\nb\n")
        self.assertEqual(P("a\nb\n", "@@ -1,0 +2 @@\n+m\n"), "a\nm\nb\n")
        self.assertEqual(P("a\nb\n", "@@ -2,0 +3 @@\n+e\n"), "a\nb\ne\n")

    def test_creation_from_empty(self):
        self.assertEqual(P("", "--- /dev/null\n+++ b/new\n@@ -0,0 +1,3 @@\n+a\n+\n+c\n"), "a\n\nc\n")
        self.assertEqual(P("", "@@ -0,0 +1,2 @@\n+a\n+b\n" + NL), "a\nb")
        self.bad("", "@@ -1 +1 @@\n-a\n+b\n")

    def test_delete_everything(self):
        self.assertEqual(P("a\nb\n", "@@ -1,2 +0,0 @@\n-a\n-b\n"), "")
        self.assertEqual(P("a\nb", "@@ -1,2 +0,0 @@\n-a\n-b\n" + NL), "")

    def test_no_newline_old_side(self):
        self.assertEqual(P("x\na", "@@ -2 +2 @@\n-a\n" + NL + "+a\n"), "x\na\n")
        self.bad("x\na", "@@ -2 +2 @@\n-a\n+b\n")
        self.bad("x\na\n", "@@ -2 +2 @@\n-a\n" + NL + "+b\n")

    def test_no_newline_new_side_and_both(self):
        self.assertEqual(P("x\na\n", "@@ -2 +2 @@\n-a\n+a\n" + NL), "x\na")
        self.assertEqual(P("x\na", "@@ -1,2 +1,2 @@\n-x\n+y\n a\n" + NL), "y\na")
        self.bad("a\nb\n", "@@ -1 +1 @@\n-a\n+c\n" + NL)

    def test_open_end_blocks_insertion_at_end(self):
        self.assertEqual(P("a", "@@ -1,0 +2 @@\n+b\n"), "b\na")

    def test_marker_must_be_in_last_hunk_and_well_placed(self):
        self.bad("a\nb", "@@ -1 +1 @@\n-a\n+A\n" + NL + "@@ -2 +2 @@\n-b\n" + NL + "+B\n")
        self.bad("a", NL + "@@ -1 +1 @@\n-a\n+b\n")
        self.bad("a", "@@ -1 +1 @@\n-a\n" + NL + NL + "+b\n")
        self.bad("a\nb", "@@ -1,2 +1,2 @@\n-a\n" + NL + " b\n+c\n")

    def test_crlf_original_preserved(self):
        self.assertEqual(P("a\r\nb\r\nc\r\n", "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"), "a\r\nB\r\nc\r\n")
        self.assertEqual(P("a\r\nb\r\n", "@@ -2 +2,2 @@\r\n b\r\n+c\r\n"), "a\r\nb\r\nc\r\n")
        self.assertEqual(P("a\r\nb", "@@ -2 +2 @@\n-b\n" + NL + "+b\n"), "a\r\nb\r\n")

    def test_mixed_terminators(self):
        self.assertEqual(P("a\nb\r\nc\n", "@@ -2,2 +2,3 @@\n b\n+n\n c\n"), "a\nb\r\nn\nc\n")
        self.assertEqual(P("a\r\nb\nc\n", "@@ -2,2 +2,3 @@\n b\n+n\n c\n"), "a\r\nb\nn\r\nc\n")
        self.assertEqual(P("a", "@@ -1 +1,2 @@\n-a\n" + NL + "+a\n+b\n"), "a\nb\n")

    def test_only_lf_splits_lines(self):
        old = "x y\nm\rn\nk\x0bz\n"
        self.assertEqual(P(old, "@@ -2 +2 @@\n-m\rn\n+M\n"), "x y\nM\nk\x0bz\n")
        self.assertEqual(P(old, "@@ -3 +3,2 @@\n k\x0bz\n+w\x85v\n"), old + "w\x85v\n")

    def test_exact_match_required(self):
        self.bad("a\n", "@@ -1 +1 @@\n-a \n+b\n")
        self.bad("a\n", "@@ -1 +1 @@\n-A\n+b\n")
        self.bad("a\nb\n", "@@ -1,3 +1,3 @@\n a\n b\n-c\n+d\n")

    def test_empty_body_line_is_context(self):
        self.assertEqual(P("a\n\nb\n", "@@ -1,3 +1,3 @@\n a\n\n-b\n+c\n"), "a\n\nc\n")

    def test_malformed_structure(self):
        for d in ["", "\n", "--- a\n+++ b\n", "@@ -1 +1 @@\n-a\n+b\n\n", "@@ -1 +1 @@\n-a\n+b\njunk\n",
                  "diff --git a/f b/f\n@@ -1 +1 @@\n-a\n+b\n", "@@ -1 +1 @@\n-a\n", "@@ -1 +1 @@\n-a\n+b\n+c\n",
                  "@@ -1 +1 @@\n*a\n+b\n", "@@ -1,0 +1,0 @@\n", "@@ -0 +1 @@\n-a\n+b\n", "@@ -1 +1\n-a\n+b\n",
                  "@@ -a +1 @@\n-a\n+b\n", "@@ -1 +1 @@x\n-a\n+b\n"]:
            self.bad("a\nb\n", d)

    def test_only_value_error(self):
        for d in ["@@ -1000000 +1 @@\n-z\n+b\n", "@@ -1,99 +1 @@\n-a\n+b\n", "\\\n"]:
            self.bad("a\n", d)


unittest.main()
