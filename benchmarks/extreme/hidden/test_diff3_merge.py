import os, sys, time, unittest
sys.path.insert(0, os.environ["SRC"])
from diff3_merge import merge


def C(x, b, y):
    return "<<<<<<< ours\n" + x + "||||||| base\n" + b + "=======\n" + y + ">>>>>>> theirs\n"


class H(unittest.TestCase):
    def check(self, table):
        for (base, ours, theirs), want in table:
            self.assertEqual(merge(base, ours, theirs), want, repr((base, ours, theirs)))

    def test_empty_inputs(self):
        self.check([(("", "", ""), ("", False)),
                    (("", "x\n", ""), ("x\n", False)),
                    (("", "", "y"), ("y", False)),
                    (("", "x\n", "x\n"), ("x\n", False))])

    def test_identical(self):
        self.check([(("a\nb\n", "a\nb\n", "a\nb\n"), ("a\nb\n", False)),
                    (("a\nb", "a\nb", "a\nb"), ("a\nb", False))])

    def test_one_side_changes(self):
        self.check([(("a\nb\nc\n", "a\nB\nc\n", "a\nb\nc\n"), ("a\nB\nc\n", False)),
                    (("a\nb\nc\n", "a\nb\nc\n", "a\nb\nC\nd\n"), ("a\nb\nC\nd\n", False)),
                    (("a\nb\nc\n", "", "a\nb\nc\n"), ("", False))])

    def test_separated_changes_merge(self):
        self.check([(("a\nb\nc\n", "A\nb\nc\n", "a\nb\nC\n"), ("A\nb\nC\n", False)),
                    (("1\n2\n3\n4\n5\n", "0\n1\n2\n3\n4\n5\n", "1\n2\n3\n4\n5\n6\n"), ("0\n1\n2\n3\n4\n5\n6\n", False))])

    def test_adjacent_changes_conflict(self):
        self.check([(("a\nb\nc\n", "A\nb\nc\n", "a\nB\nc\n"), (C("A\nb\n", "a\nb\n", "a\nB\n") + "c\n", True)),
                    (("1\n2\n3\n4\n5\n6\n7\n", "1\nA\n3\n4\n5\nB\n7\n", "1\nA\n3\n4\nC\n6\n7\n"),
                     ("1\nA\n3\n4\n" + C("5\nB\n", "5\n6\n", "C\n6\n") + "7\n", True))])

    def test_same_change_both_sides_is_clean(self):
        self.check([(("a\nb\nc\n", "a\nX\nc\n", "a\nX\nc\n"), ("a\nX\nc\n", False)),
                    (("a\n", "z\na\n", "z\na\n"), ("z\na\n", False)),
                    (("a\nb\nc\n", "a\nc\n", "a\nc\n"), ("a\nc\n", False))])

    def test_delete_vs_modify_conflict(self):
        self.check([(("a\nb\nc\n", "a\nc\n", "a\nB\nc\n"), ("a\n" + C("", "b\n", "B\n") + "c\n", True)),
                    (("a\nb\n", "", "a\nB\n"), (C("", "a\nb\n", "a\nB\n"), True))])

    def test_delete_next_to_insert_conflicts(self):
        self.check([(("a\n", "", "a\nb\n"), (C("", "a\n", "a\nb\n"), True))])

    def test_insert_same_place_conflict(self):
        self.check([(("a\nb\n", "a\nX\nb\n", "a\nY\nb\n"), ("a\n" + C("X\n", "", "Y\n") + "b\n", True)),
                    (("a\n", "a\nx\n", "a\ny\n"), ("a\n" + C("x\n", "", "y\n"), True))])

    def test_insert_start_and_end(self):
        self.check([(("a\n", "z\na\n", "a\nz\n"), ("z\na\nz\n", False))])

    def test_empty_base_conflict_has_empty_base_section(self):
        self.check([(("", "x\n", "y\n"), (C("x\n", "", "y\n"), True))])

    def test_missing_newline_added_inside_conflict(self):
        self.check([(("", "x", "y"), (C("x\n", "", "y\n"), True)),
                    (("a\nb\n", "a\nx", "a\ny"), ("a\n" + C("x\n", "b\n", "y\n"), True)),
                    (("a", "a\nb\n", "a\nc\n"), (C("a\nb\n", "a\n", "a\nc\n"), True))])

    def test_missing_newline_clean_copied_verbatim(self):
        self.check([(("a\nb\n", "a\nb", "a\nb\n"), ("a\nb", False)),
                    (("a\nb", "a\nb\n", "a\nb"), ("a\nb\n", False)),
                    (("a\nb\nc\n", "A\nb\nc\n", "a\nb\nc"), ("A\nb\nc", False))])

    def test_final_newline_makes_line_distinct(self):
        self.check([(("a\nb", "a\nb\nc", "a\nb\n"), ("a\n" + C("b\nc\n", "b\n", "b\n"), True))])

    def test_crlf_is_distinct_content(self):
        self.check([(("a\nb\nc\n", "a\r\nb\nc\n", "a\nb\nC\n"), ("a\r\nb\nC\n", False)),
                    (("a\nb\nc\n", "a\r\nb\nc\n", "a\nb\r\nc\n"), (C("a\r\nb\n", "a\nb\n", "a\nb\r\n") + "c\n", True)),
                    (("a\nb\nc\n", "a\r\nb\nc\n", "a\r\nb\nc\n"), ("a\r\nb\nc\n", False))])

    def test_crlf_files(self):
        self.check([(("a\r\nb\r\nc\r\n", "A\r\nb\r\nc\r\n", "a\r\nb\r\nC\r\n"), ("A\r\nb\r\nC\r\n", False))])

    def test_lone_cr_is_not_a_line_break(self):
        self.check([(("p\rq\nr\n", "p\rq\nR\n", "P\rq\nr\n"), (C("p\rq\nR\n", "p\rq\nr\n", "P\rq\nr\n"), True))])

    def test_unicode_separators_are_not_line_breaks(self):
        self.check([(("x y\nz\n", "x y\nZ\n", "X y\nz\n"),
                     (C("x y\nZ\n", "x y\nz\n", "X y\nz\n"), True)),
                    (("a\x0cb\nc\n", "a\x0cB\nc\n", "A\x0cb\nc\n"), (C("a\x0cB\n", "a\x0cb\n", "A\x0cb\n") + "c\n", True)),
                    (("a\x85b\nc\n", "a\x85b\nc\n", "a\x85B\nc\n"), ("a\x85B\nc\n", False))])

    def test_whitespace_not_normalised(self):
        self.check([(("a\nb\n", "a \nb\n", "a\nb \n"), (C("a \nb\n", "a\nb\n", "a\nb \n"), True)),
                    (("a\n\nb\n", "a\n\n\nb\n", "a\nb\n"), ("a\n" + C("\n\n", "\n", "") + "b\n", True))])

    def test_lcs_tie_skips_base_line(self):
        self.check([(("x\ny\n", "y\nx\n", "X\ny\n"), (C("", "x\n", "X\n") + "y\nx\n", True))])

    def test_lcs_tie_clean_result(self):
        self.check([(("c\na\n", "a\n", "a\na\n"), ("a\na\n", False))])

    def test_exact_lcs_walk_not_other_diff(self):
        self.check([(("a\na\n", "b\na\n", "a\n"), (C("b\na\n", "a\na\n", "a\n"), True))])

    def test_repeated_lines(self):
        self.check([(("a\na\na\n", "a\na\n", "a\na\na\na\n"), ("a\na\n" + C("", "a\n", "a\na\n"), True)),
                    (("x\na\nx\n", "x\na\nx\nx\n", "x\nx\n"), ("x\nx\nx\n", False))])

    def test_multiple_conflicts_and_clean_parts(self):
        base = "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
        ours = "1\nO2\n3\n4\n5\nX\n7\n8\nO9\n"
        theirs = "1\nT2\n3\n4\n5\nX\n7\n8\nT9\n"
        want = "1\n" + C("O2\n", "2\n", "T2\n") + "3\n4\n5\nX\n7\n8\n" + C("O9\n", "9\n", "T9\n")
        self.check([((base, ours, theirs), (want, True))])

    def test_conflict_flag_false_when_merge_clean(self):
        out, flag = merge("a\nb\nc\nd\n", "a\nB\nc\nd\n", "a\nb\nc\nD\n")
        self.assertEqual((out, flag), ("a\nB\nc\nD\n", False))
        self.assertIs(flag, False)

    def test_markers_in_content_are_plain_lines(self):
        self.check([(("=======\n", "=======\nx\n", "y\n=======\n"), ("y\n=======\nx\n", False))])

    def test_whole_file_rewrites(self):
        self.check([(("a\nb\n", "c\nd\n", "e\nf\n"), (C("c\nd\n", "a\nb\n", "e\nf\n"), True)),
                    (("a\nb\n", "c\nd\n", "c\nd\n"), ("c\nd\n", False))])

    def test_type_errors(self):
        for args in [(None, "", ""), ("", b"a", ""), ("", "", ["a"]), (1, 2, 3)]:
            with self.assertRaises(TypeError, msg=repr(args)):
                merge(*args)

    def test_size(self):
        base = "".join("line %d\n" % i for i in range(400))
        ours = base.replace("line 10\n", "ours 10\n").replace("line 300\n", "")
        theirs = base.replace("line 200\n", "theirs 200\n") + "tail\n"
        want = base.replace("line 10\n", "ours 10\n").replace("line 300\n", "").replace("line 200\n", "theirs 200\n") + "tail\n"
        t = time.time()
        self.assertEqual(merge(base, ours, theirs), (want, False))
        self.assertLess(time.time() - t, 5)


unittest.main()
