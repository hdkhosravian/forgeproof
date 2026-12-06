import sys, unittest
sys.path.insert(0, "src")
from toml_lite import loads

class T(unittest.TestCase):
    def test_key_value(self): self.assertEqual(loads('a = 1\nb = "x"'), {'a': 1, 'b': 'x'})
    def test_table(self): self.assertEqual(loads('[t]\nk = true'), {'t': {'k': True}})
    def test_array(self): self.assertEqual(loads('a = [1, 2]'), {'a': [1, 2]})

unittest.main()
