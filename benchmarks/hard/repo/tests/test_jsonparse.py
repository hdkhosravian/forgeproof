import sys, unittest
sys.path.insert(0, "src")
from jsonparse import parse_json

class T(unittest.TestCase):
    def test_object_and_array(self): self.assertEqual(parse_json(' {"a": [1, 2.5, -3], "b": {}} '), {"a": [1, 2.5, -3], "b": {}})
    def test_scalars(self): self.assertEqual([parse_json(t) for t in ('true', 'false', 'null', '42', '"hi\\n"')], [True, False, None, 42, "hi\n"])
    def test_invalid(self):
        with self.assertRaises(ValueError): parse_json('[1,]')

unittest.main()
