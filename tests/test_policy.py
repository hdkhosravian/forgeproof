"""Offline signature and owner/delegate scope controls."""
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.authority.policy import SignedDocument, admit, signing_bytes, verify_policy


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.private = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "delegate", "controller"), 1)}
        self.keys = {name: key.public_key().public_bytes(serialization.Encoding.Raw,
                     serialization.PublicFormat.Raw) for name, key in self.private.items()}
        self.body = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}

    def signed(self, name, purpose, body):
        return SignedDocument(body, name, self.private[name].sign(signing_bytes(purpose, body)))

    def test_owner_and_delegated_policy(self):
        self.assertEqual(verify_policy(self.signed("owner", "policy", self.body), None,
                                       self.keys, {"owner"}), self.body)
        grant = self.signed("owner", "delegation", {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"], "delegate": "delegate"})
        self.assertEqual(verify_policy(self.signed("delegate", "policy", self.body), grant,
                                       self.keys, {"owner"}), self.body)
        widened = {**self.body, "scope": ["next_integer.py", "private.py"]}
        with self.assertRaises(ValueError):
            verify_policy(self.signed("delegate", "policy", widened), grant, self.keys, {"owner"})

    def test_delegate_cannot_replace_criteria(self):
        grant = self.signed("owner", "delegation", {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"], "delegate": "delegate"})
        changed = {**self.body, "criteria": ["replacement"]}
        with self.assertRaises(ValueError):
            verify_policy(self.signed("delegate", "policy", changed), grant, self.keys, {"owner"})

    def test_controller_cannot_sign_policy_or_tamper(self):
        with self.assertRaises(ValueError):
            verify_policy(self.signed("controller", "policy", self.body), None, self.keys, {"owner"})
        policy = self.signed("owner", "policy", self.body)
        altered = SignedDocument({**self.body, "criteria": ["replacement"]}, policy.signer, policy.signature)
        with self.assertRaises(ValueError):
            verify_policy(altered, None, self.keys, {"owner"})

    def test_controller_admits_only_approved_request(self):
        policy = self.signed("owner", "policy", self.body)
        calls = []
        def sign(data):
            calls.append(data)
            return self.private["controller"].sign(data)
        admission = admit(policy, None, self.keys, {"owner"}, {"controller"},
                          self.body, "controller", sign)
        self.assertEqual(admission.body["request"], self.body)
        self.assertEqual(len(calls), 1)
        for request in ({**self.body, "scope": ["private.py"]},
                        {**self.body, "criteria": ["replacement"]}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                admit(policy, None, self.keys, {"owner"}, {"controller"},
                      request, "controller", sign)
        self.assertEqual(len(calls), 1)
        replacement = self.signed("controller", "policy", {**self.body, "criteria": ["replacement"]})
        with self.assertRaises(ValueError):
            admit(replacement, None, self.keys, {"owner"}, {"controller"},
                  replacement.body, "controller", sign)
        self.assertEqual(len(calls), 1)

    def test_controller_cannot_alias_owner_key(self):
        policy = self.signed("owner", "policy", self.body)
        aliased = {**self.keys, "controller": self.keys["owner"]}
        calls = []
        with self.assertRaises(ValueError):
            admit(policy, None, aliased, {"owner"}, {"controller"}, self.body,
                  "controller", lambda data: calls.append(data))
        self.assertEqual(calls, [])

    def test_rejects_malformed_document_and_duplicate_criteria(self):
        from forgeproof.authority.policy import verify_admission
        with self.assertRaises(ValueError):
            verify_policy(None, None, self.keys, {"owner"})
        with self.assertRaises(ValueError):
            verify_policy(SignedDocument(self.body, "owner", "not-bytes"), None, self.keys, {"owner"})
        with self.assertRaises(ValueError):
            verify_policy(SignedDocument(self.body, ["unhashable"], bytes(64)), None, self.keys, {"owner"})
        with self.assertRaises(ValueError):
            verify_admission(SignedDocument(["not-dict"], "controller", bytes(64)), self.keys, {"owner"}, {"controller"})
        duplicated = {**self.body, "criteria": ["successor", "successor"]}
        with self.assertRaises(ValueError):
            verify_policy(self.signed("owner", "policy", duplicated), None, self.keys, {"owner"})
        # A second controller cannot sign a delegated policy admitted by the first controller.
        other_priv = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
        other_pub = other_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys = {**self.keys, "controller-2": other_pub}
        grant = self.signed("owner", "delegation", {**self.body, "delegate": "controller-2"})
        delegated = SignedDocument(self.body, "controller-2", other_priv.sign(signing_bytes("policy", self.body)))
        with self.assertRaises(ValueError):
            admit(delegated, grant, keys, {"owner"}, {"controller", "controller-2"},
                  self.body, "controller", self.private["controller"].sign)
