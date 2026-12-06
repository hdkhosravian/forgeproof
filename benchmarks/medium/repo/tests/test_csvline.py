import sys, unittest
sys.path.insert(0, "src")
from csvline import parse_csv_line

class T(unittest.TestCase):
    def test_plain(self): self.assertEqual(parse_csv_line('a,b,c'), ['a', 'b', 'c'])
    def test_quoted_comma(self): self.assertEqual(parse_csv_line('a,"b,c",d'), ['a', 'b,c', 'd'])
    def test_empty(self): self.assertEqual(parse_csv_line(''), [''])

unittest.main()
