import sys, unittest
sys.path.insert(0, "src")
from regex_lite import match

class T(unittest.TestCase):
    def test_literal_search(self): self.assertEqual(match("bc", "abcd"), ("bc",))
    def test_group(self): self.assertEqual(match("(b+)c", "abbbc"), ("bbbc", "bbb"))
    def test_no_match(self): self.assertIsNone(match("x", "abc"))

unittest.main()
