"""Offline project smoke check."""

import unittest

import forgeproof


class ProjectSmokeTest(unittest.TestCase):
    def test_package_is_importable(self):
        self.assertIsNotNone(forgeproof.__file__)
