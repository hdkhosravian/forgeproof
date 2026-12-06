import os, subprocess, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from regex_lite import match

def timed(code, limit):
    """Run code in a fresh interpreter; fail if it is slower than `limit` seconds."""
    try:
        subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.environ['SRC']!r})\n{code}"],
                       check=True, timeout=limit, capture_output=True)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"over {limit}s") from None

class H(unittest.TestCase):
    def test_leftmost_search(self):
        self.assertEqual(match("b+", "aabbbc"), ("bbb",))
        self.assertEqual(match("x*", "abc"), ("",))
        self.assertEqual(match("a|b", "cba"), ("b",))
        self.assertIsNone(match("c", "ab"))
        self.assertEqual(match("", ""), ("",))

    def test_alternation_priority_not_longest(self):
        self.assertEqual(match("a|ab", "ab"), ("a",))
        self.assertEqual(match("(a|ab)(c|bcd)", "abcd"), ("abcd", "a", "bcd"))
        self.assertEqual(match("(|a)b", "ab"), ("ab", "a"))
        self.assertEqual(match("(a|)", "a"), ("a", "a"))

    def test_greedy_and_lazy(self):
        self.assertEqual(match("a+?", "aaa"), ("a",))
        self.assertEqual(match("(a+?)b", "aaab"), ("aaab", "aaa"))
        self.assertEqual(match("(a*?)(a*)", "aaa"), ("aaa", "", "aaa"))
        self.assertEqual(match("(a??)a", "aa"), ("a", ""))
        self.assertEqual(match("<(.*)>", "<a><b>"), ("<a><b>", "a><b"))
        self.assertEqual(match("<(.*?)>", "<a><b>"), ("<a>", "a"))

    def test_group_numbering_and_none(self):
        self.assertEqual(match("(a)|(b)", "xb"), ("b", None, "b"))
        self.assertEqual(match("((a)(b))?c", "c"), ("c", None, None, None))
        self.assertEqual(match("(a)*", "b"), ("", None))
        self.assertEqual(match("()", "x"), ("", ""))

    def test_repeated_group_keeps_last_and_stale_captures(self):
        self.assertEqual(match("((a)|b)+", "ab"), ("ab", "b", "a"))
        self.assertEqual(match("(a|b)*", "ab"), ("ab", "b"))
        self.assertEqual(match("(a|(b))+", "ba"), ("ba", "a", "b"))

    def test_empty_iterations(self):
        self.assertEqual(match("(a?)*", "aa"), ("aa", ""))
        self.assertEqual(match("(a*)+", "b"), ("", ""))
        self.assertEqual(match("(a*?)*", "aa"), ("", ""))
        self.assertEqual(match("()*", "x"), ("", ""))
        self.assertEqual(match("(a|)+b", "aab"), ("aab", ""))
        self.assertEqual(match("(a*)*b", "aab"), ("aab", ""))

    def test_anchors(self):
        self.assertEqual(match("^a", "ba"), None)
        self.assertEqual(match("a$", "ab\na"), ("a",))
        self.assertIsNone(match("a$", "a\n"))
        self.assertEqual(match("^$", ""), ("",))
        self.assertEqual(match("b|^a", "ab"), ("a",))
        self.assertEqual(match("(^|x)y", "xy"), ("xy", "x"))

    def test_dot_and_newline(self):
        self.assertIsNone(match(".", "\n"))
        self.assertEqual(match("a.c", "aéc"), ("aéc",))
        self.assertEqual(match("[^a]", "\n"), ("\n",))

    def test_ascii_escapes(self):
        self.assertEqual(match(r"\d+", "x٣٤ 42"), ("42",))
        self.assertEqual(match(r"\w+", "été_1"), ("t",))
        self.assertEqual(match(r"\s+", "a \t\x0b\x0c\r\n b"), ("\t\x0b\x0c\r\n ",))
        self.assertEqual(match(r"\.\\\(\)\[\]\{\}\*\+\?\|\^\$\-", r".\()[]{}*+?|^$-"), (r".\()[]{}*+?|^$-",))

    def test_classes(self):
        self.assertEqual(match("[a-c]+", "xxbcaz"), ("bca",))
        self.assertEqual(match("[^a-c]+", "abxyc"), ("xy",))
        self.assertEqual(match("[-a]+", "b-a-"), ("-a-",))
        self.assertEqual(match("[a-]+", "b-a-"), ("-a-",))
        self.assertEqual(match(r"[\]]", "a]"), ("]",))
        self.assertEqual(match("[a^]+", "x^a"), ("^a",))
        self.assertEqual(match(r"[\d\s.]+", "ab1 .2c"), ("1 .2",))
        self.assertEqual(match("[a-a]", "ba"), ("a",))

    def test_literals_specials_in_text(self):
        self.assertEqual(match("a-b", "xa-b"), ("a-b",))
        self.assertEqual(match("é+", "xéé"), ("éé",))
        self.assertEqual(match(" \n", "a \nb"), (" \n",))

    def test_invalid_quantifiers(self):
        for p in ["*a", "a**", "a+*", "a*??", "a++", "a?+", "(*a)", "a|*", "^*", "$?", "(?:a)", "(?=a)"]:
            with self.assertRaises(ValueError, msg=p):
                match(p, "a")

    def test_invalid_groups_and_braces(self):
        for p in ["(a", "a)", "(()", ")(", "a{2}", "a{2,3}", "a]", "}"]:
            with self.assertRaises(ValueError, msg=p):
                match(p, "a")

    def test_invalid_classes(self):
        for p in ["[]", "[^]", "[abc", "[z-a]", "[a-c-e]", r"[a-\d]", r"[\w-z]", "[a[]", "[]a]"]:
            with self.assertRaises(ValueError, msg=p):
                match(p, "a")

    def test_invalid_escapes(self):
        for p in ["a\\", r"\1", r"(a)\1", r"\b", r"\n", r"\D", r"\Z", r"\x41", "\\é", "\\ "]:
            with self.assertRaises(ValueError, msg=p):
                match(p, "a")

    def test_validation_with_empty_text_and_types(self):
        with self.assertRaises(ValueError):
            match("(", "")
        for p, t in [(None, "a"), ("a", None), (b"a", "a"), ("a", b"a"), (1, "a")]:
            with self.assertRaises(ValueError):
                match(p, t)

    def test_differential_against_re(self):
        import re
        cases = [("(a|b)*?c", "abc"), ("(a+)(b+)?", "aaab"), ("(ab|a)(bc|c)?", "abc"), ("((a|b)c)+", "acbcac"),
                 ("(a?)(a?)(a?)aaa", "aaa"), ("([ab]*)(b)", "abab"), ("(a*)*$", "aab"), ("(\\w+)\\s(\\w+)", "hi there"),
                 ("((a*)b)*c", "abbac"), ("(.)(.)?$", "xyz")]
        for p, t in cases:
            m = re.search(p.replace("$", "\\Z"), t, re.ASCII)
            self.assertEqual(match(p, t), m and (m.group(0),) + m.groups(), (p, t))

    def test_no_exponential_blowup(self):
        timed('from regex_lite import match\nassert match("(a?)" * 30 + "a" * 30, "a" * 30)[0] == "a" * 30', 10)
        timed('from regex_lite import match\nassert match("(a*)*b", "a" * 10000) is None', 10)
        timed('from regex_lite import match\nassert match("(x+x+)+y", "x" * 10000) is None', 10)

unittest.main()
