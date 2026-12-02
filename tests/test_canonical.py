"""Independent examples for the restricted canonical JSON profile."""
import unittest

from forgeproof.core.canonical import canonical_json, parse_json


class CanonicalJsonTest(unittest.TestCase):
    def test_fixed_vector_and_key_order(self):
        expected = '{"a":[true,null,-4],"z":"€\\n"}'.encode()
        self.assertEqual(canonical_json(parse_json(b'{"z":"\\u20ac\\n","a":[true,null,-4]}')), expected)
        self.assertEqual(canonical_json(parse_json(b'{"a":[true,null,-4],"z":"\\u20ac\\n"}')), expected)

    def test_utf16_key_order(self):
        self.assertEqual(canonical_json({"\ue000": 1, "\U00010000": 2}), '{"\U00010000":2,"\ue000":1}'.encode())

    def test_rejects_bad_inputs(self):
        for data in (b'{"a":1,"a":2}', b'{"x":1.0}', b'NaN', b'9007199254740992', b'"\\ud800"', b'"\xff"'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_json(data)
        with self.assertRaises(ValueError):
            canonical_json({1: "invalid key"})
