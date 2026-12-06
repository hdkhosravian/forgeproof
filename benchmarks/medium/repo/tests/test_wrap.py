import sys, unittest
sys.path.insert(0, "src")
from wrap import wrap_text

class T(unittest.TestCase):
    def test_basic(self): self.assertEqual(wrap_text('aaa bbb ccc', 7), 'aaa bbb\nccc')
    def test_long_word(self): self.assertEqual(wrap_text('a verylongword b', 4), 'a\nverylongword\nb')
    def test_newline_is_space(self): self.assertEqual(wrap_text('a\nb', 5), 'a b')

unittest.main()
