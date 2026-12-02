"""Offline role and route configuration boundaries."""
import unittest
from dataclasses import FrozenInstanceError

from forgeproof.core.routes import HAIKU_PREFERENCES, ROLES, resolve_binding


class RoutesTest(unittest.TestCase):
    def test_defaults_pin_every_role(self):
        self.assertEqual(len(HAIKU_PREFERENCES), 4)
        for role in ROLES:
            with self.subTest(role=role):
                binding = resolve_binding("task", "epoch", "release", role)
                self.assertEqual((binding.task, binding.epoch, binding.release, binding.role),
                                 ("task", "epoch", "release", role))
                self.assertEqual((binding.route, binding.preference), ("fake", "haiku"))
                with self.assertRaises(FrozenInstanceError):
                    binding.route = "other"

    def test_solver_override_does_not_change_other_roles(self):
        overrides = {"solver": "fake-alternate"}
        self.assertEqual(resolve_binding("t", "e", "r", "solver", overrides).route, "fake-alternate")
        for role in ROLES[1:]:
            self.assertEqual(resolve_binding("t", "e", "r", role, overrides),
                             resolve_binding("t", "e", "r", role))
        self.assertEqual(dict(HAIKU_PREFERENCES), {role: "haiku" for role in ROLES})

    def test_unknown_or_unqualified_values_fail(self):
        for args in (("t", "e", "r", "solver", {"solver": "live"}),
                     ("t", "e", "r", "solver", {"unknown": "fake"}),
                     ("t", "e", "r", "unknown", None),
                     ("", "e", "r", "solver", None)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                resolve_binding(*args)
