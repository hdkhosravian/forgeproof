import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from wrap import wrap_text

class H(unittest.TestCase):
    def test_collapse_ws(self): self.assertEqual(wrap_text('a   b\t c', 20), 'a b c')
    def test_exact_width(self): self.assertEqual(wrap_text('aa bb', 5), 'aa bb'); self.assertEqual(wrap_text('aa bb', 4), 'aa\nbb')
    def test_long_word(self): self.assertEqual(wrap_text('hi extraordinarily ok', 5), 'hi\nextraordinarily\nok')
    def test_paragraphs(self): self.assertEqual(wrap_text('a b\n\nc d', 10), 'a b\n\nc d')
    def test_many_blank_lines(self): self.assertEqual(wrap_text('a\n\n\n\nb', 10), 'a\n\nb')
    def test_single_newline_joins(self): self.assertEqual(wrap_text('a\nb', 10), 'a b')
    def test_strip(self): self.assertEqual(wrap_text('  \n a b \n\n', 10), 'a b')
    def test_empty(self): self.assertEqual(wrap_text('', 5), ''); self.assertEqual(wrap_text('  \n\n ', 5), '')
    def test_width_invalid(self):
        with self.assertRaises(ValueError): wrap_text('a', 0)
    def test_greedy(self): self.assertEqual(wrap_text('aaa bb c dddd', 6), 'aaa bb\nc dddd')
    def test_paragraph_wrap_separately(self): self.assertEqual(wrap_text('aaa bbb\n\nccc ddd', 3), 'aaa\nbbb\n\nccc\nddd')
    def test_blank_with_spaces(self): self.assertEqual(wrap_text('a\n  \nb', 10), 'a\n\nb')
    def test_only_space_tab_newline_separate(self):
        self.assertEqual(wrap_text('a\xa0b c', 10), 'a\xa0b c')
        self.assertEqual(wrap_text('a\x0cb', 10), 'a\x0cb')

unittest.main()
