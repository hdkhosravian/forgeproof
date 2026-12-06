import os, sys, unittest
sys.path.insert(0, os.environ["SRC"])
from csvline import parse_csv_line

class H(unittest.TestCase):
    def test_doubled_quote(self): self.assertEqual(parse_csv_line('"a""b",c'), ['a"b','c'])
    def test_trailing_comma(self): self.assertEqual(parse_csv_line('a,b,'), ['a','b',''])
    def test_empty_quoted(self): self.assertEqual(parse_csv_line('"",x'), ['','x'])
    def test_only_commas(self): self.assertEqual(parse_csv_line(',,'), ['','',''])
    def test_unterminated(self):
        with self.assertRaises(ValueError): parse_csv_line('"abc')
    def test_text_after_quote(self):
        with self.assertRaises(ValueError): parse_csv_line('"a"b')
    def test_quote_in_unquoted(self):
        with self.assertRaises(ValueError): parse_csv_line('a"b')
    def test_quoted_with_spaces(self): self.assertEqual(parse_csv_line('" a , b ",c'), [' a , b ','c'])
    def test_quote_at_end_with_double(self): self.assertEqual(parse_csv_line('"x"""'), ['x"'])
    def test_single_field(self): self.assertEqual(parse_csv_line('hello'), ['hello'])
    def test_unicode(self): self.assertEqual(parse_csv_line('é,"ü,ö"'), ['é','ü,ö'])

unittest.main()
