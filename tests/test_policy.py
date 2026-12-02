"""Offline signature and owner/delegate scope controls."""
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.authority.policy import SignedDocument, signing_bytes, verify_policy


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
