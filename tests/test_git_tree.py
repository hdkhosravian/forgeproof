"""Real Git object fixtures for pre-checkout path and mode checks."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgeproof.build.tree import TreeRejected, inspect_tree


class GitTreeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "objects.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.repo)], check=True)
        self.blob = self.git("hash-object", "-w", "--stdin", data=b"safe file\n").strip().decode()

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args, data=None):
        env = {**os.environ, "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
               "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        return subprocess.run(["git", "-C", str(self.repo), *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, check=True).stdout

    def commit(self, entries):
        payload = b"".join(mode.encode() + b" " + kind.encode() + b" " + oid.encode() + b"\t" + name + b"\0"
                           for mode, kind, oid, name in entries)
        tree = self.git("mktree", "-z", "--missing", data=payload).strip().decode()
        return self.git("commit-tree", tree, data=b"fixture\n").strip().decode()

    def raw_commit(self, mode, name):
        payload = mode + b" " + name + b"\0" + bytes.fromhex(self.blob)
        tree = self.git("hash-object", "-t", "tree", "-w", "--stdin", "--literally", data=payload).strip().decode()
        return self.git("commit-tree", tree, data=b"raw fixture\n").strip().decode()

    def test_regular_files_are_enumerated_without_checkout(self):
        commit = self.commit([("100755", "blob", self.blob, b"tool"),
                              ("100644", "blob", self.blob, b"readme.txt")])
        entries = inspect_tree(self.repo, commit)
        self.assertEqual([(e.path, e.mode, e.oid) for e in entries],
                         [("readme.txt", "100644", self.blob), ("tool", "100755", self.blob)])
        self.assertFalse((self.root / "readme.txt").exists())
        with self.assertRaises(TreeRejected):
            inspect_tree(self.repo, self.blob)
        with self.assertRaises(TreeRejected):
            inspect_tree(self.repo, commit[:12])

    def test_case_collision_and_unsafe_names(self):
        commit = self.commit([("100644", "blob", self.blob, b"Readme"),
                              ("100644", "blob", self.blob, b"README")])
        self.assertEqual(len(inspect_tree(self.repo, commit, case_sensitive=True)), 2)
        with self.assertRaises(TreeRejected):
            inspect_tree(self.repo, commit, case_sensitive=False)
        for name in (b"..", b"../escape", b".git", b"bad\\path", b"invalid-\xff"):
            with self.subTest(name=name), self.assertRaises(TreeRejected):
                inspect_tree(self.repo, self.raw_commit(b"100644", name))

    def test_links_submodules_and_missing_objects_are_rejected(self):
        linked = self.commit([("120000", "blob", self.blob, b"link")])
        submodule = self.commit([("160000", "commit", "1" * 40, b"submodule")])
        missing = self.commit([("100644", "blob", "2" * 40, b"missing")])
        noncanonical_mode = self.raw_commit(b"100664", b"bad-mode")
        for commit in (linked, submodule, missing, noncanonical_mode):
            with self.subTest(commit=commit), self.assertRaises(TreeRejected):
                inspect_tree(self.repo, commit)
