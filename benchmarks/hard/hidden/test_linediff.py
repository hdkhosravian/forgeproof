import os, sys, random, unittest
sys.path.insert(0, os.environ["SRC"])
from linediff import diff_lines, apply_diff, unified


def lcs_len(a, b):
    # independent forward DP
    prev = [0] * (len(b) + 1)
    for x in a:
        cur = [0]
        for j, y in enumerate(b):
            cur.append(prev[j] + 1 if x == y else max(prev[j + 1], cur[j]))
        prev = cur
    return prev[-1]


def brute(a, b):
    """Lexicographically smallest minimal script ('=' < '-' < '+'), by enumeration."""
    n, m = len(a), len(b)
    best = [None]

    def go(i, j, s):
        if i == n and j == m:
            key = (sum(c != "=" for c in s), s.translate(str.maketrans("=-+", "012")))
            if best[0] is None or key < best[0][0]:
                best[0] = (key, s)
            return
        if i < n and j < m and a[i] == b[j]:
            go(i + 1, j + 1, s + "=")
        if i < n:
            go(i + 1, j, s + "-")
        if j < m:
            go(i, j + 1, s + "+")

    go(0, 0, "")
    ops, i, j = [], 0, 0
    for c in best[0][1]:
        if c == "=":
            ops.append(("=", a[i])); i += 1; j += 1
        elif c == "-":
            ops.append(("-", a[i])); i += 1
        else:
            ops.append(("+", b[j])); j += 1
    return ops


def L(n, start=1):
    return ["l%d" % i for i in range(start, start + n)]


class H(unittest.TestCase):
    def test_identical_and_empty(self):
        self.assertEqual(diff_lines([], []), [])
        self.assertEqual(diff_lines(["a", "", "a"], ["a", "", "a"]), [("=", "a"), ("=", ""), ("=", "a")])

    def test_one_side_empty(self):
        self.assertEqual(diff_lines([], ["x", "y"]), [("+", "x"), ("+", "y")])
        self.assertEqual(diff_lines(["x", "y"], []), [("-", "x"), ("-", "y")])
        r = diff_lines(["a"], ["b"])
        self.assertIsInstance(r, list)
        self.assertTrue(all(isinstance(t, tuple) and len(t) == 2 for t in r))
        self.assertEqual(r, [("-", "a"), ("+", "b")])

    def test_swap_tiebreak(self):
        self.assertEqual(diff_lines(["A", "B"], ["B", "A"]), [("-", "A"), ("=", "B"), ("+", "A")])

    def test_repeats_earliest_match(self):
        self.assertEqual(diff_lines(["x", "x"], ["x"]), [("=", "x"), ("-", "x")])
        self.assertEqual(diff_lines(["x"], ["x", "x"]), [("=", "x"), ("+", "x")])
        self.assertEqual(diff_lines(["x", "y", "x"], ["x"]), [("=", "x"), ("-", "y"), ("-", "x")])

    def test_deletes_before_inserts_in_block(self):
        self.assertEqual(diff_lines(list("abcd"), ["a", "X", "Y", "d"]),
                         [("=", "a"), ("-", "b"), ("-", "c"), ("+", "X"), ("+", "Y"), ("=", "d")])
        self.assertEqual(diff_lines(["a", "b"], ["c", "d", "e"]),
                         [("-", "a"), ("-", "b"), ("+", "c"), ("+", "d"), ("+", "e")])

    def test_minimal_count_property(self):
        rnd = random.Random(20240607)
        for _ in range(500):
            a = [rnd.choice("abcd") for _ in range(rnd.randint(0, 14))]
            b = [rnd.choice("abcd") for _ in range(rnd.randint(0, 14))]
            ops = diff_lines(a, b)
            edits = sum(op != "=" for op, _ in ops)
            self.assertEqual(edits, len(a) + len(b) - 2 * lcs_len(a, b), (a, b, ops))
            self.assertEqual([l for op, l in ops if op != "+"], a)
            self.assertEqual([l for op, l in ops if op != "-"], b)
            self.assertTrue(all(op in "=-+" for op, _ in ops))

    def test_tiebreak_matches_enumeration(self):
        rnd = random.Random(99)
        for _ in range(300):
            a = [rnd.choice("abc") for _ in range(rnd.randint(0, 6))]
            b = [rnd.choice("abc") for _ in range(rnd.randint(0, 6))]
            self.assertEqual(diff_lines(a, b), brute(a, b), (a, b))

    def test_inputs_not_mutated_and_large(self):
        a = L(1200)
        b = [("X%d" % i if i % 100 == 50 else l) for i, l in enumerate(a)]
        b[300:300] = ["N1", "N2", "N3"]
        a0, b0 = list(a), list(b)
        ops = diff_lines(a, b)
        self.assertEqual((a, b), (a0, b0))
        self.assertEqual(sum(op != "=" for op, _ in ops), 12 * 2 + 3)
        self.assertEqual(apply_diff(a, ops), b)

    def test_apply_roundtrip_and_arbitrary_scripts(self):
        rnd = random.Random(5)
        for _ in range(200):
            a = [rnd.choice("abc") for _ in range(rnd.randint(0, 8))]
            b = [rnd.choice("abc") for _ in range(rnd.randint(0, 8))]
            self.assertEqual(apply_diff(a, diff_lines(a, b)), b)
        self.assertEqual(apply_diff(["a"], [("-", "a"), ("+", "a")]), ["a"])
        self.assertEqual(apply_diff(["a", "b"], [("+", "z"), ("=", "a"), ["-", "b"], ("+", "y")]), ["z", "a", "y"])
        self.assertEqual(apply_diff([], []), [])
        a = ["p", "q"]
        apply_diff(a, [("=", "p"), ("-", "q")])
        self.assertEqual(a, ["p", "q"])

    def test_apply_errors(self):
        bad = [
            (["a"], [("=", "b")]),
            (["a"], [("-", "b")]),
            (["a", "b"], [("=", "a")]),
            (["a", "b"], []),
            (["a"], [("=", "a"), ("=", "a")]),
            (["a"], [("-", "a"), ("-", "a")]),
            ([], [("-", "a")]),
            (["a"], [("?", "a")]),
            (["a"], [("=", "a"), ("x", "q")]),
            (["a", "b"], [("+", "b"), ("=", "b")]),
        ]
        for a, ops in bad:
            with self.assertRaises(ValueError, msg=repr((a, ops))):
                apply_diff(a, ops)

    def test_unified_equal(self):
        self.assertEqual(unified([], []), [])
        self.assertEqual(unified(["a", "b"], ["a", "b"]), [])
        self.assertEqual(unified(["a"], ["a"], context=0), [])

    def test_unified_basic_context(self):
        a = L(10)
        b = list(a); b[4] = "X"
        self.assertEqual(unified(a, b), ["@@ -2,7 +2,7 @@", " l2", " l3", " l4", "-l5", "+X", " l6", " l7", " l8"])
        self.assertEqual(unified(a, b, context=1), ["@@ -4,3 +4,3 @@", " l4", "-l5", "+X", " l6"])
        self.assertEqual(unified(["a"], ["b"]), ["@@ -1,1 +1,1 @@", "-a", "+b"])

    def test_unified_file_edges(self):
        self.assertEqual(unified(list("abcde"), list("Xbcde")), ["@@ -1,4 +1,4 @@", "-a", "+X", " b", " c", " d"])
        self.assertEqual(unified(list("abcde"), list("abcdX")), ["@@ -2,4 +2,4 @@", " b", " c", " d", "-e", "+X"])
        self.assertEqual(unified(["a", "b"], ["a", "c"], context=50), ["@@ -1,2 +1,2 @@", " a", "-b", "+c"])

    def test_unified_zero_length_ranges(self):
        self.assertEqual(unified([], ["x", "y"]), ["@@ -0,0 +1,2 @@", "+x", "+y"])
        self.assertEqual(unified(["x", "y"], []), ["@@ -1,2 +0,0 @@", "-x", "-y"])
        self.assertEqual(unified(list("pqr"), list("pqNr"), context=0), ["@@ -2,0 +3,1 @@", "+N"])
        self.assertEqual(unified(list("pqr"), list("pr"), context=0), ["@@ -2,1 +1,0 @@", "-q"])
        self.assertEqual(unified(list("pq"), list("q"), context=0), ["@@ -1,1 +0,0 @@", "-p"])
        self.assertEqual(unified(list("pq"), list("Npq"), context=0), ["@@ -0,0 +1,1 @@", "+N"])
        self.assertEqual(unified(list("pq"), list("pqN"), context=0), ["@@ -2,0 +3,1 @@", "+N"])
        self.assertEqual(unified(list("abc"), list("abXc"), context=1), ["@@ -2,2 +2,3 @@", " b", "+X", " c"])

    def test_unified_merge_boundary(self):
        a = L(8)
        b = list(a); b[1] = "X"; b[4] = "Y"
        self.assertEqual(unified(a, b, context=1),
                         ["@@ -1,6 +1,6 @@", " l1", "-l2", "+X", " l3", " l4", "-l5", "+Y", " l6"])
        c = list(a); c[1] = "X"; c[5] = "Y"
        self.assertEqual(unified(a, c, context=1),
                         ["@@ -1,3 +1,3 @@", " l1", "-l2", "+X", " l3",
                          "@@ -5,3 +5,3 @@", " l5", "-l6", "+Y", " l7"])
        self.assertEqual(unified(a, c, context=2),
                         ["@@ -1,8 +1,8 @@", " l1", "-l2", "+X", " l3", " l4", " l5", "-l6", "+Y", " l7", " l8"])

    def test_unified_context_zero_hunks(self):
        self.assertEqual(unified(list("abc"), ["X", "b", "Y"], context=0),
                         ["@@ -1,1 +1,1 @@", "-a", "+X", "@@ -3,1 +3,1 @@", "-c", "+Y"])
        a = L(5)
        b = list(a); b[1] = "X"; b[3] = "Y"  # one equal line between the changes
        self.assertEqual(unified(a, b, context=0),
                         ["@@ -2,1 +2,1 @@", "-l2", "+X", "@@ -4,1 +4,1 @@", "-l4", "+Y"])

    def test_unified_offsets_after_net_insert(self):
        a = L(10)
        b = ["l1", "N1", "N2"] + a[1:9] + ["Z"]
        self.assertEqual(unified(a, b, context=1),
                         ["@@ -1,2 +1,4 @@", " l1", "+N1", "+N2", " l2",
                          "@@ -9,2 +11,2 @@", " l9", "-l10", "+Z"])

    def test_unified_verbatim_lines(self):
        self.assertEqual(unified(["", "-x"], ["", "+x"]), ["@@ -1,2 +1,2 @@", " ", "--x", "++x"])
        self.assertEqual(unified(["@@ -1 +1 @@", " s"], [" s"]), ["@@ -1,2 +1,1 @@", "-@@ -1 +1 @@", "  s"])

    def test_unified_uses_tiebreak_and_validates(self):
        self.assertEqual(unified(["A", "B"], ["B", "A"]), ["@@ -1,2 +1,2 @@", "-A", " B", "+A"])
        self.assertEqual(unified(["x", "x"], ["x"]), ["@@ -1,2 +1,1 @@", " x", "-x"])
        for bad in (-1, -5):
            with self.assertRaises(ValueError):
                unified(["a"], ["b"], context=bad)

    def test_unified_reconstructs_random(self):
        rnd = random.Random(7)
        for _ in range(300):
            a = [rnd.choice("abcd") for _ in range(rnd.randint(0, 20))]
            b = [rnd.choice("abcd") for _ in range(rnd.randint(0, 20))]
            ctx = rnd.randint(0, 4)
            out = unified(a, b, context=ctx)
            if a == b:
                self.assertEqual(out, [])
                continue
            # apply hunks to a using only the header numbers
            res, pos, k = [], 0, 0
            while k < len(out):
                h = out[k]; k += 1
                self.assertTrue(h.startswith("@@ -") and h.endswith(" @@"), h)
                o, n = h[4:-3].split(" +")
                ol, os_ = map(int, o.split(",")); nl, ns = map(int, n.split(","))
                start = ol - 1 if os_ else ol
                self.assertGreaterEqual(start, pos)
                res += a[pos:start]; pos = start
                oc = nc = 0
                while k < len(out) and not out[k].startswith("@@ -"):
                    t, line = out[k][0], out[k][1:]; k += 1
                    if t != "+":
                        self.assertEqual(a[pos], line); pos += 1; oc += 1
                    if t != "-":
                        res.append(line); nc += 1
                self.assertEqual((oc, nc), (os_, ns))
                self.assertEqual(nl, len(res) - ns + 1 if ns else len(res))
            res += a[pos:]
            self.assertEqual(res, b)


unittest.main()
