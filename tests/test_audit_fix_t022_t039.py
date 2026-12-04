"""Audit regressions for the S1 rows T022-T039 (Linux x86-64, Python 3.12, git)."""
import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from forgeproof.build import tree as tree_module
from forgeproof.build.fixture import BASE, BuildFailure, observe_fixture_environment, run_fixture_build
from forgeproof.build.patch import PatchRejected, apply_and_check, capture_checked_tree
from forgeproof.build.supervised import capture_fixture_build, start_fixture_build
from forgeproof.build.tree import TreeRejected, inspect_tree
from forgeproof.storage.blobs import BlobStore

import test_build_binding as binding_fixtures
import test_fixture_delivery as delivery_fixtures
import test_fixture_receipts as receipt_fixtures
import test_target_observation as target_fixtures
from fixture_packet_seed import keys, seed

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
       "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, env=ENV, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout


class TreeAuditTest(unittest.TestCase):
    """T022: pre-checkout inspection ignores ambient Git state and enforces the documented bounds."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "objects.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.repo)], check=True)
        self.blob = git(self.repo, "hash-object", "-w", "--stdin", data=b"safe\n").strip().decode()

    def tearDown(self):
        self.temp.cleanup()

    def commit(self, entries):
        payload = b"".join(mode.encode() + b" " + kind.encode() + b" " + oid.encode() + b"\t" + name + b"\0"
                           for mode, kind, oid, name in entries)
        tree = git(self.repo, "mktree", "-z", "--missing", data=payload).strip().decode()
        return git(self.repo, "commit-tree", tree, data=b"fixture\n").strip().decode()

    def raw_commit(self, name):
        payload = b"100644 " + name + b"\0" + bytes.fromhex(self.blob)
        tree = git(self.repo, "hash-object", "-t", "tree", "-w", "--stdin", "--literally", data=payload).strip().decode()
        return git(self.repo, "commit-tree", tree, data=b"raw\n").strip().decode()

    def test_replacement_refs_do_not_alter_the_inspected_commit(self):
        first = self.commit([("100644", "blob", self.blob, b"one")])
        second = self.commit([("100644", "blob", self.blob, b"two")])
        git(self.repo, "replace", first, second)
        self.assertEqual([entry.path for entry in inspect_tree(self.repo, first)], ["one"])

    def test_documented_size_depth_and_entry_bounds(self):
        two = self.commit([("100644", "blob", self.blob, b"a"), ("100644", "blob", self.blob, b"b")])
        with mock.patch.object(tree_module, "_MAX_ENTRIES", 1), self.assertRaises(TreeRejected):
            inspect_tree(self.repo, two)
        inner = git(self.repo, "mktree", data=f"100644 blob {self.blob}\tf\n".encode()).strip().decode()
        nested = self.commit([("040000", "tree", inner, b"dir")])
        with mock.patch.object(tree_module, "_MAX_DEPTH", 1), self.assertRaises(TreeRejected):
            inspect_tree(self.repo, nested)
        with mock.patch.dict(tree_module._MAX_BYTES, {"blob": 3}), self.assertRaises(TreeRejected):
            inspect_tree(self.repo, two)
        self.assertEqual(len(inspect_tree(self.repo, nested)), 1)

    def test_control_characters_in_names_are_rejected(self):
        for name in (b"line\nbreak", b"tab\there", b"del\x7fname", b"nul\x01"):
            with self.subTest(name=name), self.assertRaises(TreeRejected):
                inspect_tree(self.repo, self.raw_commit(name))

    def test_case_collision_target_is_refused_by_the_build_entry_point(self):
        """AT-F12 slice: Readme and README with different contents are refused on a case-folding target."""
        other = git(self.repo, "hash-object", "-w", "--stdin", data=b"other\n").strip().decode()
        commit = self.commit([("100644", "blob", self.blob, b"Readme"), ("100644", "blob", other, b"README")])
        self.assertEqual(len(inspect_tree(self.repo, commit)), 2)
        with self.assertRaises(TreeRejected):
            inspect_tree(self.repo, commit, case_sensitive=False)
        patch = b"diff --git a/x b/x\nnew file mode 100644\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+x\n"
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, commit, patch, allowed_paths={"x"}, case_sensitive=False)


class PatchAuditTest(unittest.TestCase):
    """T023: exact delivered bytes, executable and protected-prefix scope."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "--object-format=sha1")
        (self.repo / "tests").mkdir()
        (self.repo / "tests/a.py").write_text("a\n")
        (self.repo / "allowed.txt").write_text("allowed\n")
        (self.repo / "tool").write_text("tool\n")
        (self.repo / "tool").chmod(0o755)
        (self.repo / "dir").mkdir()
        (self.repo / "dir/with space.txt").write_text("spaced\n")
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "-qm", "base")
        self.base = git(self.repo, "rev-parse", "HEAD").strip().decode()

    def tearDown(self):
        self.temp.cleanup()

    def patch(self):
        git(self.repo, "add", "--all")
        return git(self.repo, "diff", "--cached", "--binary", "--full-index", "-M", "HEAD")

    def reset(self):
        git(self.repo, "reset", "--hard", "-q", "HEAD")
        git(self.repo, "clean", "-fdq")

    def test_base_blobs_are_reverified_when_copied_into_the_isolated_database(self):
        import zlib
        from forgeproof.build import patch as patch_module
        (self.repo / "dir/with space.txt").write_text("edited\n")
        self.assertEqual(apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"dir/with space.txt"}).changed_paths,
                         ("dir/with space.txt",))
        self.reset()
        (self.repo / "new.txt").write_text("new\n")
        patch = self.patch()
        oid = git(self.repo, "rev-parse", "HEAD:allowed.txt").strip().decode()
        real = patch_module.inspect_tree_object
        def corrupt_after_inspection(repo, tree, **kwargs):
            result = real(repo, tree, **kwargs)
            if Path(repo) == self.repo:
                path = self.repo / ".git/objects" / oid[:2] / oid[2:]
                path.chmod(0o600)
                path.write_bytes(zlib.compress(b"blob 3\0bad"))
            return result
        with mock.patch.object(patch_module, "inspect_tree_object", side_effect=corrupt_after_inspection):
            with self.assertRaises(PatchRejected):
                apply_and_check(self.repo, self.base, patch, allowed_paths={"new.txt"})

    def test_ambient_git_configuration_cannot_rewrite_delivered_bytes(self):
        config = Path(self.temp.name) / "gitconfig"
        config.write_text("[apply]\n\twhitespace = fix\n")
        (self.repo / "allowed.txt").write_text("allowed\ntrailing   \n")
        patch = self.patch()
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(config)}):
            _, blobs = capture_checked_tree(self.repo, self.base, patch, allowed_paths={"allowed.txt"})
        self.assertEqual(blobs["allowed.txt"][1], b"allowed\ntrailing   \n")

    def test_executable_addition_removal_and_move_are_rejected_but_content_edit_is_not(self):
        (self.repo / "new-tool").write_text("x\n")
        (self.repo / "new-tool").chmod(0o755)
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"new-tool"})
        self.reset()
        (self.repo / "tool").unlink()
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"tool"})
        self.reset()
        (self.repo / "tool").rename(self.repo / "moved-tool")
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"tool", "moved-tool"})
        self.reset()
        (self.repo / "tool").write_text("edited\n")
        result = apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"tool"})
        self.assertEqual(result.changed_paths, ("tool",))

    def test_protected_directory_prefix_and_unicode_spelling(self):
        (self.repo / "tests/a.py").write_text("changed\n")
        patch = self.patch()
        for protected in ({"tests"}, {"tests/"}, {"TESTS"}):
            with self.subTest(protected=protected), self.assertRaises(PatchRejected):
                apply_and_check(self.repo, self.base, patch, allowed_paths={"tests/a.py"},
                                protected_paths=protected, case_sensitive=False)
        self.assertEqual(apply_and_check(self.repo, self.base, patch, allowed_paths={"tests/a.py"},
                                         protected_paths={"test"}).changed_paths, ("tests/a.py",))
        self.reset()
        name = "é.txt"
        (self.repo / name).write_text("x\n")
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={name}, protected_paths={"é.txt"})

    def test_at_f01_protected_rename_mode_and_equivalent_encodings(self):
        """AT-F01: each unauthorized handoff is denied; two authorized encodings bind by their own digests."""
        (self.repo / "tests/a.py").rename(self.repo / "tests/b.py")
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"tests/a.py", "tests/b.py"},
                            protected_paths={"tests/a.py"})
        self.reset()
        (self.repo / "allowed.txt").chmod(0o755)
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, self.base, self.patch(), allowed_paths={"allowed.txt"})
        self.reset()
        (self.repo / "allowed.txt").write_text("changed\n")
        plain = self.patch()
        mailed = b"From: fixture\n\n" + plain
        first = apply_and_check(self.repo, self.base, plain, allowed_paths={"allowed.txt"})
        second = apply_and_check(self.repo, self.base, mailed, allowed_paths={"allowed.txt"})
        self.assertEqual(first.final_tree, second.final_tree)
        self.assertEqual((first.patch_digest, second.patch_digest),
                         (hashlib.sha256(plain).hexdigest(), hashlib.sha256(mailed).hexdigest()))
        self.assertNotEqual(first.patch_digest, second.patch_digest)


class BuildAuditTest(unittest.TestCase):
    """T024-T026: fresh output root, no-output control, safe capture and signed-record shape."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main", str(ROOT / "fixtures/reference/base.bundle"),
                        str(self.repo)], check=True)
        self.patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        self.environment = observe_fixture_environment()

    def tearDown(self):
        self.temp.cleanup()

    def build(self, **kwargs):
        return run_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                 expected_environment=self.environment, output_parent=self.root, **kwargs)

    def test_no_output_build_fails_for_the_missing_output_not_a_stale_sibling(self):
        (self.root / "next_integer.py").write_bytes(b"stale at the output parent")
        stale = self.root / "stale"
        stale.mkdir()
        (stale / "next_integer.py").write_bytes(b"stale elsewhere")
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(BuildFailure, "produced no declared build artifact"):
            self.build(recipe="fixture-empty-control-v1")
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertTrue(self.build().artifact.is_file())

    def test_platform_pin_is_enforced_not_merely_compared(self):
        foreign = replace(self.environment, system="Darwin")
        with mock.patch("forgeproof.build.fixture.observe_fixture_environment", return_value=foreign):
            with self.assertRaisesRegex(BuildFailure, "requires Linux x86-64"):
                run_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                  expected_environment=foreign, output_parent=self.root)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ["reference.git"])

    def start(self):
        session = start_fixture_build(self.repo, BASE, self.patch, allowed_paths={"next_integer.py"},
                                      expected_environment=self.environment, output_parent=self.root)
        self.addCleanup(session.close)
        self.assertEqual(session.wait(), 0)
        return session

    def test_swapped_output_root_or_result_redirect_never_seals(self):
        store = BlobStore(self.root / "store")
        session = self.start()
        result = session.result()
        moved = result.root.with_name(result.root.name + "-moved")
        result.root.rename(moved)
        result.root.symlink_to(moved)
        with self.assertRaises(BuildFailure):
            capture_fixture_build(session, store)
        self.assertEqual(list(store.blobs.iterdir()), [])
        other = self.start()
        outside = self.root / "elsewhere" / "outside"
        outside.mkdir(parents=True)
        original = other.result()
        (outside / "next_integer.py").write_bytes(original.artifact.read_bytes())
        (outside / "next_integer.py").chmod(0o644)
        data = json.loads(other._result_path.read_text())
        data.update(root=str(outside), artifact=str(outside / "next_integer.py"))
        other._result_path.write_text(json.dumps(data))
        with self.assertRaisesRegex(BuildFailure, "outside its fresh output parent"):
            capture_fixture_build(other, store)
        self.assertEqual(list(store.blobs.iterdir()), [])

    def test_at_c02_tree_b_digest_collision_and_executable_never_reach_signing(self):
        """AT-C02: patch A with tested tree B, target collision and an added executable are all rejected."""
        fixture = binding_fixtures.BuildBindingTest("runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        private, trust, excluded = fixture.builder()
        signed = []
        other = fixture.patch.replace(b"Print a successor for the supplied integer.", b"Different candidate documentation.")
        session = fixture.start(other)
        self.addCleanup(session.close)
        with self.assertRaises(BuildFailure):
            fixture.sign_build(session, fixture.patch, private, trust, excluded, lambda data: signed.append(data))
        self.assertEqual(signed, [])
        self.assertEqual(list(fixture.store.blobs.iterdir()), [])
        executable = (b"diff --git a/generated b/generated\nnew file mode 100755\n--- /dev/null\n+++ b/generated\n"
                      b"@@ -0,0 +1 @@\n+#!/bin/sh\n")
        with self.assertRaises(PatchRejected):
            apply_and_check(self.repo, BASE, executable, allowed_paths={"generated"})


class ReceiptAuditTest(unittest.TestCase):
    """T029/T032: a conclusive receipt count is not defeated by a signed failure of the same obligation."""

    @classmethod
    def setUpClass(cls):
        delivery_fixtures.FixtureDeliveryTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        delivery_fixtures.FixtureDeliveryTest.tearDownClass()

    def setUp(self):
        self.d = delivery_fixtures.FixtureDeliveryTest("runTest")
        self.d.setUp()
        self.addCleanup(self.d.tearDown)

    def publish(self, intent, **changes):
        from forgeproof.delivery.eligibility import publish_fixture_packet
        args = dict(build_record=self.d.build_record, trusted_builders=self.d.builder_trust,
                    excluded_builder_keys=(), signed_plan=self.d.plan, observation=self.d.observation,
                    store=self.d.fx.build.store, drivers={"positive-driver": receipt_fixtures.DRIVER},
                    trusted_verifiers=self.d.fx.trust, revoked=self.d.fx.revoked, excluded_verifier_keys=(),
                    repositories={"fixture": self.d.fx.build.repo}, clock=lambda: 1234, recipients={"alice": "reviewer"},
                    access_until=5000, base_bundle=(ROOT / "fixtures/reference/base.bundle").read_bytes())
        return publish_fixture_packet(self.d.fx.service, "alice", self.d.fx.task, intent, **{**args, **changes})

    def test_signed_failure_vetoes_earlier_pass_and_holds_publication(self):
        fx = self.d.fx
        self.assertEqual(fx.count(self.d.issued.obligation), 1)
        failing = fx.resign_with_observation(self.d.issued.receipt, outcome="FAIL", invocation="e" * 32, challenge="1" * 64)
        self.assertTrue(fx.accept(failing, self.d.issued.obligation))
        self.assertEqual(fx.count(self.d.issued.obligation), 0)
        self.assertEqual(self.d.assess().status, "HOLD_COVERAGE")
        self.assertEqual(self.publish("vetoed"), {"status": "HOLD_COVERAGE"})
        self.assertEqual(fx.db.execute("SELECT COUNT(*) FROM fixture_packets").fetchone()[0], 0)

    def test_at_r01_substituted_subject_blocks_and_the_tested_one_publishes_after_completion(self):
        """AT-R01: artifact B is blocked even with matching names and plan; artifact A publishes after normal completion."""
        store = self.d.fx.build.store
        changed = store.seal(store.stage(b"print('generated variant B')\n"))
        substituted = replace(self.d.observation, sealed_blob=changed, artifact_sha256=changed, source_sha256=changed)
        self.assertEqual(self.publish("variant-b", observation=substituted), {"status": "HOLD_SUBJECT"})
        self.d.fx.service.complete_fake_attempt("alice", self.d.fx.task, "complete", 1)
        self.assertEqual(self.publish("variant-a"), {"status": "PUBLISHED_FIXTURE"})
        self.assertEqual(self.d.fx.db.execute("SELECT COUNT(*) FROM fixture_packets").fetchone()[0], 1)

    def test_every_packet_blob_is_integrity_checked_before_a_grant(self):
        from forgeproof.core.canonical import parse_json
        from forgeproof.delivery.reads import read_fixture_packet
        self.assertEqual(self.publish("blobs"), {"status": "PUBLISHED_FIXTURE"})
        store, db = self.d.fx.build.store, self.d.fx.db
        manifest_blob = db.execute("SELECT manifest_blob FROM fixture_packets").fetchone()[0]
        body = parse_json(store.read(manifest_blob))["body"]
        digests = {"manifest": manifest_blob, "base": body["validity"]["base_bundle_blob"],
                   "patch": body["validity"]["patch_blob"], "build": body["validity"]["build_blob"],
                   "subject": body["subject"]}
        for name, digest in digests.items():
            path = store.blobs / digest
            original = path.read_bytes()
            path.chmod(0o600)
            try:
                path.write_bytes(b"x" + original[1:])
                with self.subTest(blob=name), self.assertRaises(ValueError):
                    read_fixture_packet(db, store, self.d.fx.task, "reviewer", authorize=lambda *_: True, clock=lambda: 1235)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM fixture_read_grants").fetchone()[0], 0)
            finally:
                path.write_bytes(original)
                path.chmod(0o400)
        self.assertIn("subject", read_fixture_packet(db, store, self.d.fx.task, "reviewer",
                                                     authorize=lambda *_: True, clock=lambda: 4999))
        with self.assertRaises(LookupError):
            read_fixture_packet(db, store, self.d.fx.task, "reviewer", authorize=lambda *_: True, clock=lambda: 5000)

    def test_status_and_replay_carry_no_packet_reference(self):
        self.assertEqual(self.publish("status"), {"status": "PUBLISHED_FIXTURE"})
        manifest_blob = self.d.fx.db.execute("SELECT manifest_blob FROM fixture_packets").fetchone()[0]
        status = self.d.fx.service.status("alice", self.d.fx.task)
        replay = self.d.fx.service.replay("alice", self.d.fx.task, 0)
        self.assertNotIn(manifest_blob, json.dumps(status) + json.dumps(replay))


class TargetAuditTest(unittest.TestCase):
    def test_non_branch_ref_and_relative_repository_are_denied(self):
        fixture = target_fixtures.TargetObservationTest("runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        tag = fixture.fixture.sign("owner", "fixture_grant", {**fixture.grant.body, "ref": "refs/tags/v1"})
        with self.assertRaises(ValueError):
            fixture.observe(tag)
        with self.assertRaises(ValueError):
            fixture.observe(repositories={"fixture": "relative.git"})


class _Recorder:
    def __init__(self):
        self.calls = []

    def status(self, principal, task):
        self.calls.append((principal, task))
        return {"task": task}


class SocketAuditTest(unittest.TestCase):
    def setUp(self):
        from forgeproof.transport.unix import FixtureSocketServer
        self.temp = tempfile.TemporaryDirectory()
        os.chmod(self.temp.name, 0o700)
        self.path = Path(os.path.realpath(self.temp.name)) / "controller.sock"
        self.recorder = _Recorder()
        self.server = FixtureSocketServer(self.path, self.recorder, principal="alice", allowed_uid=os.geteuid())
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.server.close)

    def exchange(self, request):
        import threading
        from forgeproof.transport.unix import fixture_call
        worker = threading.Thread(target=self.server.serve_once)
        worker.start()
        try:
            return fixture_call(self.path, request)
        finally:
            worker.join(timeout=5)

    def test_socket_is_owner_only_and_extra_params_or_unknown_ops_do_not_dispatch(self):
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.exchange({"version": 1, "op": "status", "params": {"task": "t"}})["ok"])
        for request in ({"version": 1, "op": "status", "params": {"task": "t", "extra": 1}},
                        {"version": 1, "op": "shell", "params": {}},
                        {"version": 1, "op": "status", "params": {"task": "t"}, "extra": True},
                        {"version": True, "op": "status", "params": {"task": "t"}}):
            with self.subTest(request=request):
                self.assertFalse(self.exchange(request)["ok"])
        self.assertEqual(self.recorder.calls, [("alice", "t")])

    def test_client_refuses_foreign_server_identity_and_loose_modes(self):
        from forgeproof.transport.unix import fixture_call
        request = {"version": 1, "op": "status", "params": {"task": "t"}}
        with self.assertRaises((ValueError, PermissionError)):
            fixture_call(self.path, request, server_uid=os.geteuid() + 1)
        os.chmod(self.path, 0o660)
        with self.assertRaises(PermissionError):
            fixture_call(self.path, request)
        os.chmod(self.path, 0o600)
        os.chmod(self.temp.name, 0o750)
        with self.assertRaises(ValueError):
            fixture_call(self.path, request)
        os.chmod(self.temp.name, 0o700)
        self.assertEqual(self.recorder.calls, [])


class OfflineAcceptanceIdsTest(unittest.TestCase):
    """T039: catalog IDs exercised through the fixture server and CLI entry points (partial, see docs)."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(os.path.realpath(cls.temp.name))
        cls.sock = cls.root / "controller.sock"
        cls.server = subprocess.Popen([sys.executable, "-m", "forgeproof.transport.fixture_server", "--socket", str(cls.sock),
            "--db", str(cls.root / "controller.db"), "--fixture-store", str(cls.root / "fixture-store"), "--fake-attempt"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert cls.server.stdout.readline().strip() == "READY"
        request = {"repository": "fixture", "text": "unseen acceptance task", "scope": ["next_integer.py"],
                   "criteria": ["successor"], "route": "fake"}
        cls.tasks = {}
        for name in ("negative", "positive"):
            submit = subprocess.run([sys.executable, "-m", "forgeproof.transport.cli", "--socket", str(cls.sock), "submit",
                "--intent", "acceptance-" + name, "--request-json", json.dumps({**request, "text": "unseen " + name})],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            cls.tasks[name] = json.loads(submit.stdout)["result"]["task"]
        cls.seeded = {"negative": seed(cls.root, cls.tasks["negative"], negatives=True),
                      "positive": seed(cls.root, cls.tasks["positive"])}

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.communicate(timeout=5)
        cls.temp.cleanup()

    def fetch(self, name):
        _, public = keys()
        command = [sys.executable, "-m", "forgeproof.transport.cli", "--socket", str(self.sock), "fetch",
                   "--task", self.tasks[name], "--recipient", "fixture-owner", "--builder-id", "builder",
                   "--builder-key", public["builder"].hex()]
        for role in ("owner", "controller", "verifier"):
            command.extend(["--excluded-key", public[role].hex()])
        return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

    def count(self, sql, name):
        with sqlite3.connect(self.root / "controller.db") as db:
            return db.execute(sql, (self.tasks[name],)).fetchone()[0]

    def test_at_r01_substituted_subject_blocked_and_tested_subject_retrieved(self):
        """AT-R01: B is held before any packet; A (the tested bytes) is retrieved exactly through the TUI-facing fetch."""
        self.assertEqual(self.count("SELECT COUNT(*) FROM fixture_packets WHERE task=?", "negative"), 0)
        denied = self.fetch("negative")
        self.assertNotEqual(denied.returncode, 0)
        self.assertNotIn(b"base_bundle", denied.stdout)
        allowed = self.fetch("positive")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        subject = base64.b64decode(json.loads(allowed.stdout)["result"]["subject"])
        self.assertEqual(hashlib.sha256(subject).hexdigest(), self.seeded["positive"]["subject"])
        self.assertEqual(self.count("SELECT COUNT(*) FROM fixture_read_grants WHERE task=?", "positive"), 1)

    def test_at_c02_and_at_f01_scope_drift_never_reaches_a_packet(self):
        """AT-C02/AT-F01: the out-of-scope build was refused (asserted by the seed) and left no read or notification."""
        self.assertEqual(self.count("SELECT COUNT(*) FROM fixture_read_grants WHERE task=?", "negative"), 0)
        self.assertEqual(self.count("SELECT COUNT(*) FROM outbox o JOIN events e ON e.sequence=o.event_sequence "
                                    "WHERE e.entity=? AND o.notification_key LIKE 'fixture-packet:%'", "negative"), 0)

    def test_at_f11_spurious_diagnostic_closed_then_contradiction_holds_green_subject(self):
        """AT-F11: spurious diagnostic closes; reproducible contradiction holds the previously green subject."""
        with sqlite3.connect(self.root / "controller.db") as db:
            rows = db.execute("SELECT disposition FROM fixture_diagnostics WHERE task=? ORDER BY revision",
                              (self.tasks["negative"],)).fetchall()
            green = db.execute("SELECT observation FROM fixture_receipts WHERE task=?", (self.tasks["negative"],)).fetchall()
        self.assertEqual([row[0] for row in rows], ["IRRELEVANT_CLOSED", "CONTRADICTION_PENDING"])
        self.assertEqual([json.loads(row[0])["outcome"] for row in green], ["PASS"])
        self.assertNotEqual(self.fetch("negative").returncode, 0)


if __name__ == "__main__":
    unittest.main()
