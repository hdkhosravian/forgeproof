"""Audit regressions for rows T001-T021 (fixture, core, storage, controller, fake gateway, lab).

Each class names the row it covers. Upstream Harness² checks are skipped unless the pinned tree is
importable (set PYTHONPATH to the extracted archive, see docs/reproductions/harness2.md).
"""
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.attempt import BASE, PATCH_SHA256, FakeAttempt
from forgeproof.controller.submit import SubmitController
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.records import canonical_record
from forgeproof.core.routes import ROLES, resolve_binding
from forgeproof.gateway.fake import FakeEvent, FakeGateway
from forgeproof.gateway.stream import StreamAssembler, ValidatedText, assemble
from forgeproof.storage.blobs import BlobIntegrityError, BlobStore
from forgeproof.storage.outbox import commit_blob_effect, dispatch_pending
from forgeproof.storage.sqlite import (StateConflict, compare_and_append, initialize_state, open_store, put_record,
                                       read_record)

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "fixtures" / "reference"
HAS_HARNESS2 = importlib.util.find_spec("harness2") is not None
SNAPSHOT = b'{"type":"SnapshotManifest","version":1,"body":{"base":"a","patch":"b","tree":"%s","materials":[]}}'


def run_git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class ReferenceFixtureTest(unittest.TestCase):
    """T001 and the rehearsal mechanics of T002."""

    def test_t001_pinned_object_resolves_from_the_bundle(self):
        bundle = REFERENCE / "base.bundle"
        with tempfile.TemporaryDirectory() as temp:
            scratch = Path(temp) / "scratch"  # `git bundle verify` needs some repository, not this one
            run_git("init", "-q", str(scratch))
            self.assertIn("complete history", subprocess.run(["git", "bundle", "verify", str(bundle)], cwd=scratch,
                                                    capture_output=True, text=True, check=True).stdout)
            self.assertEqual(run_git("bundle", "list-heads", str(bundle), cwd=scratch), BASE + " refs/heads/main")
            checkout = Path(temp) / "base"
            run_git("clone", "-q", "-b", "main", str(bundle), str(checkout))
            self.assertEqual(run_git("rev-parse", "HEAD", cwd=checkout), BASE)
            self.assertEqual(run_git("cat-file", "-t", BASE, cwd=checkout), "commit")
            self.assertEqual(run_git("ls-tree", "-r", "--name-only", BASE, cwd=checkout), "next_integer.py")

    def export_solver_view(self, destination):
        subprocess.run([sys.executable, str(REFERENCE / "export_solver.py"), str(destination)], check=True)

    def test_t001_documented_defect_and_artifact_command_match_the_base(self):
        readme = (REFERENCE / "README.md").read_text(encoding="utf-8")
        for stated in (BASE, "python3 next_integer.py INTEGER", "`-1` produces `-1` instead of `0`"):
            self.assertIn(stated, readme)
        with tempfile.TemporaryDirectory() as temp:
            view = Path(temp) / "solver"
            self.export_solver_view(view)

            def invoke(argument):
                return subprocess.run([sys.executable, str(view / "next_integer.py"), argument],
                                      capture_output=True, text=True)
            self.assertEqual((invoke("4").returncode, invoke("4").stdout), (0, "5\n"))
            self.assertEqual(invoke("-1").stdout, "-1\n")  # the observable reference defect
            bad = invoke("not-a-number")
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, "")

    def test_t001_packaged_assets_are_identical_to_the_reference_assets(self):
        import importlib.resources
        package = importlib.resources.files("forgeproof.fixtures_data")
        for name in ("base.bundle", "fake-proposal.patch"):
            self.assertEqual((package / name).read_bytes(), (REFERENCE / name).read_bytes(), name)
        self.assertEqual(hashlib.sha256((package / "fake-proposal.patch").read_bytes()).hexdigest(), PATCH_SHA256)

    def test_t002_private_controls_fail_base_and_incomplete_fix_and_stay_out_of_solver_view(self):
        # The real private store is deliberately outside this repository. This rehearses the mechanics
        # against the real base: a driver, a known fix and an incomplete fix live only in a temp store.
        driver = ("import subprocess, sys\n"
                  "cases = {'-5': '-4', '-2': '-1', '-1': '0', '0': '1', '4': '5'}\n"
                  "ok = all(subprocess.run([sys.executable, '-I', sys.argv[1], k], capture_output=True, text=True).stdout"
                  " == v + '\\n' for k, v in cases.items())\n"
                  "sys.exit(0 if ok else 1)\n")
        known_fix = "import sys\nprint(int(sys.argv[1]) + 1)\n"
        incomplete = "import sys\nv = int(sys.argv[1])\nprint(v + 1 if v >= -1 else v)\n"
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            private = temp / "private"
            private.mkdir()
            (private / "driver.py").write_text(driver)
            (private / "known_fix.py").write_text(known_fix)
            (private / "incomplete_fix.py").write_text(incomplete)
            view = temp / "solver"
            self.export_solver_view(view)

            def verdict(subject):
                return subprocess.run([sys.executable, str(private / "driver.py"), str(subject)]).returncode
            self.assertNotEqual(verdict(view / "next_integer.py"), 0)
            self.assertNotEqual(verdict(private / "incomplete_fix.py"), 0)
            self.assertEqual(verdict(private / "known_fix.py"), 0)
            self.assertEqual({p.name for p in view.iterdir()}, {"README.md", "next_integer.py"})
            exported = b"".join(p.read_bytes() for p in view.iterdir())
            for secret in (known_fix, incomplete, driver):
                self.assertNotIn(secret.encode(), exported)


class ProjectMetadataTest(unittest.TestCase):
    """T003 and the pinned-script half of T004."""

    def test_t003_python_312_metadata_and_documented_command(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        self.assertEqual(project["requires-python"], ">=3.12,<3.13")
        self.assertEqual(project["name"], "forgeproof")
        self.assertIn("python -m unittest discover -s tests", (ROOT / "README.md").read_text())
        for package in (ROOT / "forgeproof").iterdir():
            if package.is_dir() and package.name != "__pycache__":
                self.assertTrue((package / "__init__.py").is_file(), package.name)

    def test_t003_smoke_runs_without_provider_credentials(self):
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
        result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests"),
                                 "-p", "test_smoke.py"], env=env, capture_output=True, text=True, cwd=tempfile.gettempdir())
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("sha256sum") and shutil.which("realpath"), "needs a Linux userland")
    def test_t004_reproduction_script_pins_match_docs_and_reject_other_archives(self):
        script = (ROOT / "scripts" / "reproduce_harness2.sh").read_text()
        notes = (ROOT / "docs" / "reproductions" / "harness2.md").read_text()
        digest = "cac34a788b36bda093b86499ece65bd6333e27cea189b6d954a415432295d603"
        revision = "6868817518876de8fd170c6a8354daca273b6191"
        for text in (script, notes):
            self.assertIn(digest, text)
            self.assertIn(revision, text)
        with tempfile.TemporaryDirectory() as temp:
            archive, out = Path(temp) / "other.tar.gz", Path(temp) / "out"
            archive.write_bytes(b"not the pinned archive")
            result = subprocess.run(["sh", str(ROOT / "scripts" / "reproduce_harness2.sh"), str(archive), str(out)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(out.exists())


class LabMappingAuditTest(unittest.TestCase):
    """T005 plus the upstream-backed T004-T007 checks when the pinned tree is importable."""

    def test_t005_case_colliding_or_overlong_names_are_rejected_before_creating_root(self):
        from forgeproof.lab.mapping import TaskInput, TaskMapping
        with tempfile.TemporaryDirectory() as temp:
            for index, files in enumerate(({"Data.txt": b"1", "data.txt": b"2"}, {"a" * 129: b"x"})):
                root = Path(temp) / str(index)
                with self.subTest(files=list(files)), self.assertRaises(ValueError):
                    TaskMapping(root, [TaskInput("one", "domain", "prompt", files)])
                self.assertFalse(root.exists())

    def test_t005_duplicate_task_empty_inputs_and_non_bytes_are_rejected(self):
        from forgeproof.lab.mapping import TaskInput, TaskMapping
        good = TaskInput("one", "domain", "prompt", {"a.txt": b"x"})
        bad = (([good, replace(good)], "duplicate"), ([], "none"),
               ([replace(good, files={})], "no files"), ([replace(good, files={"a.txt": "text"})], "str bytes"),
               ([replace(good, prompt="")], "prompt"), ([replace(good, task_id="One")], "uppercase id"))
        with tempfile.TemporaryDirectory() as temp:
            for index, (tasks, label) in enumerate(bad):
                with self.subTest(label), self.assertRaises(ValueError):
                    TaskMapping(Path(temp) / str(index), tasks)

    def test_t005_reuse_rejects_extra_and_missing_files(self):
        from forgeproof.lab.mapping import TaskInput, TaskMapping
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "views"
            tasks = [TaskInput("one", "d", "p", {"a.txt": b"x"})]
            TaskMapping(root, tasks)
            (root / "one" / "extra.txt").write_bytes(b"oracle")
            with self.assertRaises(ValueError):
                TaskMapping(root, tasks, reuse=True)
            (root / "one" / "extra.txt").unlink()
            (root / "one" / "a.txt").unlink()
            with self.assertRaises(ValueError):
                TaskMapping(root, tasks, reuse=True)

    @unittest.skipUnless(HAS_HARNESS2, "pinned Harness2 tree is not on PYTHONPATH")
    def test_t005_to_t007_upstream_scripts_pass(self):
        upstream = Path(importlib.util.find_spec("harness2").origin).parents[1]
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), str(upstream)])}
        for script in ("check_harness_source.py", "check_fake_adapter.py", "check_fake_scheduler.py",
                       "check_fake_restart.py"):
            with self.subTest(script=script):
                result = subprocess.run([sys.executable, str(ROOT / "scripts" / script)], env=env,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class CanonicalRecordAuditTest(unittest.TestCase):
    """T008."""

    def test_rfc8785_string_escapes_and_integer_normalization(self):
        value = {"s": "\u0000\u001f\u007f \b\t\n\f\r\"\\/\U0001f600"}
        self.assertEqual(canonical_json(value).decode(),
                         '{"s":"\\u0000\\u001f\u007f \\b\\t\\n\\f\\r\\"\\\\/\U0001f600"}')
        self.assertEqual(canonical_json(parse_json(b'[-0, 9007199254740991]')), b"[0,9007199254740991]")

    def test_malformed_documents_are_rejected(self):
        for data in (b"01", b"1e2", b"[1,]", b"\xef\xbb\xbf{}", b"{} x", b'{"a":1}{"a":2}',
                     b'{"\\u0061":1,"a":2}', b'{"k":{"x":1,"x":1}}', b'{"\\ud800":1}', b'["\xed\xa0\x80"]',
                     b"Infinity", b"-Infinity", b"12345678901234567890", b'{"a":-9007199254740992}'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_json(data)
        for value in (1.5, float("nan"), {"a": {1, 2}}, (1, 2), b"bytes", 2**53):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical_json(value)

    def test_digest_domain_and_nested_type_change(self):
        record = {"type": "SnapshotManifest", "version": 1,
                  "body": {"base": "a", "patch": "b", "tree": "c", "materials": [1]}}
        encoded, digest = canonical_record(json.dumps(record).encode())
        self.assertEqual(digest, hashlib.sha256(b"forgeproof.record\x00" + encoded).hexdigest())
        self.assertNotEqual(digest, hashlib.sha256(encoded).hexdigest())
        for changed in ([True], ["1"], [None], [[1]]):
            variant = {**record, "body": {**record["body"], "materials": changed}}
            with self.subTest(changed=changed):
                self.assertNotEqual(canonical_record(json.dumps(variant).encode())[1], digest)

    def test_envelope_is_strict_even_when_values_would_canonicalize(self):
        body = {"base": "a", "patch": "b", "tree": "c", "materials": []}
        for raw in ({"type": "SnapshotManifest", "version": 1, "body": body, "extra": 1},
                    {"type": "SnapshotManifest", "version": 1, "body": {**body, "extra": 1}},
                    {"type": "SnapshotManifest", "version": 1, "body": {**body, "base": ""}},
                    {"type": "SnapshotManifest", "version": 1, "body": {**body, "base": 1}},
                    {"type": "SnapshotManifest ", "version": 1, "body": body},
                    {"type": "snapshotmanifest", "version": 1, "body": body},
                    {"type": "SnapshotManifest", "version": 1.0, "body": body},
                    {"type": "SnapshotManifest", "version": 0, "body": body}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                canonical_record(json.dumps(raw).encode())
        with self.assertRaises(ValueError):
            canonical_record(json.dumps({"type": "SnapshotManifest", "version": 1, "body": body}))  # str, not bytes
        journal = {"type": "JournalEvent", "version": 1, "body": {
            "sequence": "01", "event_type": "t", "entity": "e", "operation": "o", "policy": "p", "fence": "f",
            "version": 0, "payloads": []}}
        with self.assertRaises(ValueError):
            canonical_record(json.dumps(journal).encode())
        journal["body"]["sequence"] = "10"
        canonical_record(json.dumps(journal).encode())


class AuthorityAuditTest(unittest.TestCase):
    """T009/T010 through the submit entry point (policy.py itself belongs to another slice)."""

    def setUp(self):
        self.seeds = {name: bytes([n]) * 32 for n, name in enumerate(("owner", "controller", "mallory"), 1)}
        self.keys = {name: ed25519_public_key_from_private(seed) for name, seed in self.seeds.items()}
        self.policy_body = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}

    def signed(self, name, purpose, body):
        return SignedDocument(body, name, ed25519_sign(self.seeds[name], signing_bytes(purpose, body)))

    def test_t009_signature_purposes_are_not_interchangeable(self):
        from forgeproof.authority.policy import verify_amendment, verify_policy
        policy = self.signed("owner", "policy", self.policy_body)
        self.assertEqual(verify_policy(policy, None, self.keys, {"owner"}), self.policy_body)
        for purpose in ("delegation", "admission", "amendment", "continuation", "fixture_grant", "diagnostic"):
            with self.subTest(purpose=purpose), self.assertRaises(ValueError):
                verify_policy(self.signed("owner", purpose, self.policy_body), None, self.keys, {"owner"})
        amendment = {"task": "t", "expected_version": 0, "expected_contract_version": 1, "changes": {"criteria": ["x"]}}
        with self.assertRaises(ValueError):
            verify_amendment(self.signed("owner", "policy", amendment), self.keys, {"owner"}, {"controller"})

    def test_t009_controller_or_stranger_policy_cannot_admit_a_task(self):
        db = open_store(":memory:")
        self.addCleanup(db.close)
        for signer in ("controller", "mallory"):
            service = SubmitController(
                db, repositories={"alice": {"fixture"}}, policy=self.signed(signer, "policy", self.policy_body),
                delegation=None, keys=self.keys, owners={"owner"}, controllers={"controller"},
                controller="controller", sign=lambda data: ed25519_sign(self.seeds["controller"], data), release="r1")
            request = {"repository": "fixture", "text": "x", "scope": ["next_integer.py"],
                       "criteria": ["successor"], "route": "fake"}
            with self.subTest(signer=signer), self.assertRaises(ValueError):
                service.submit("alice", "i", request)
        for table in ("records", "states", "events", "submissions"):
            self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_t010_every_role_runs_on_the_fake_default_and_overrides_stay_scoped(self):
        gateway = FakeGateway()
        for role in ROLES:
            binding = resolve_binding("task", "epoch", "release", role, {"solver": "fake-alternate"})
            self.assertEqual(binding.route, "fake-alternate" if role == "solver" else "fake")
            self.assertEqual(binding.preference, "haiku")
            result = assemble(binding, gateway.emit(binding, "text", "inv"))
            self.assertEqual(result.text, "offline fixture response")
            if role != "solver":  # only the default-route solver proposes tools
                with self.assertRaises(ValueError):
                    gateway.emit(binding, "tool", "inv")

    def test_t010_malformed_overrides_fail(self):
        for overrides in ({"solver": ["fake"]}, {"solver": None}, {1: "fake"}, [("solver", "fake")], {"solver": "FAKE"}):
            with self.subTest(overrides=overrides), self.assertRaises((ValueError, TypeError)):
                resolve_binding("t", "e", "r", "solver", overrides)


class StorageAuditTest(unittest.TestCase):
    """T011/T012."""

    def test_t011_open_rejects_a_store_with_dangling_references_and_keeps_its_version(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "legacy.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE records (digest TEXT PRIMARY KEY, canonical BLOB NOT NULL)")
                db.execute("CREATE TABLE record_refs (source TEXT NOT NULL REFERENCES records(digest), target TEXT NOT NULL REFERENCES records(digest), PRIMARY KEY(source, target))")
                db.execute("INSERT INTO record_refs VALUES ('missing-a', 'missing-b')")  # foreign keys are off here
                db.execute("PRAGMA user_version = 1")
            with self.assertRaises(ValueError):
                open_store(path)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)

    def downgrade(self, path, version):
        """Reconstruct an older schema by removing the objects each later migration step created."""
        steps = {10: ("fixture_read_grants", "fixture_withdrawals"), 9: ("fixture_packets",),
                 8: ("fixture_plans", "fixture_diagnostics", "fixture_evidence_state"), 7: ("fixture_receipts",),
                 6: ("candidates",), 5: ("outbox", "blob_refs"), 4: ("submissions",), 3: ("events", "states"),
                 2: ("projection_meta",)}
        db = sqlite3.connect(path, isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys = OFF")
            for step in sorted(steps, reverse=True):
                if step > version:
                    for table in steps[step]:
                        db.execute(f"DROP TABLE {table}")
            if version == 6:
                db.execute("ALTER TABLE candidates DROP COLUMN status")
            db.execute(f"PRAGMA user_version = {version}")
        finally:
            db.close()

    def test_t011_every_historical_version_upgrades_with_identical_record_identities(self):
        digests = {}
        for version in range(1, 10):
            with self.subTest(from_version=version), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "store.db"
                db = open_store(path)
                for value in ("a", "b"):
                    digests[value] = put_record(db, SNAPSHOT % value.encode())
                db.execute("INSERT INTO record_refs VALUES (?, ?)", (digests["a"], digests["b"]))
                if version >= 3:
                    initialize_state(db, "task", digests["a"])
                    compare_and_append(db, "task", 0, digests["b"], "op")
                db.close()
                self.downgrade(path, version)
                upgraded = open_store(path)
                try:
                    self.assertEqual(upgraded.execute("PRAGMA user_version").fetchone()[0], 10)
                    self.assertEqual(upgraded.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                    for value in ("a", "b"):
                        self.assertEqual(canonical_record(read_record(upgraded, digests[value]))[1], digests[value])
                    self.assertEqual(upgraded.execute("SELECT COUNT(*) FROM record_refs").fetchone()[0], 1)
                    if version >= 3:
                        self.assertEqual(upgraded.execute("SELECT version, record_digest FROM states").fetchone(),
                                         (1, digests["b"]))
                    with self.assertRaises(sqlite3.IntegrityError):
                        upgraded.execute("INSERT INTO record_refs VALUES ('x', 'y')")
                finally:
                    upgraded.close()

    def test_t012_many_writers_one_version_commit_exactly_once(self):
        import concurrent.futures
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.db"
            db = open_store(path)
            before = put_record(db, SNAPSHOT % b"before")
            candidates = [put_record(db, SNAPSHOT % str(n).encode()) for n in range(6)]
            initialize_state(db, "task", before)
            db.close()
            barrier = threading.Barrier(len(candidates), timeout=10)

            def writer(index):
                connection = open_store(path)
                try:
                    barrier.wait()
                    try:
                        return compare_and_append(connection, "task", 0, candidates[index], f"key-{index}")
                    except StateConflict:
                        return None
                finally:
                    connection.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(candidates)) as pool:
                outcomes = list(pool.map(writer, range(len(candidates))))
            self.assertEqual(len([o for o in outcomes if o is not None]), 1)
            db = open_store(path)
            try:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT version FROM states").fetchone()[0], 1)
            finally:
                db.close()

    def test_t012_invalid_transitions_leave_no_event_and_keys_cannot_cross_entities(self):
        db = open_store(":memory:")
        try:
            a, b = put_record(db, SNAPSHOT % b"a"), put_record(db, SNAPSHOT % b"b")
            initialize_state(db, "one", a)
            initialize_state(db, "two", a)
            for args in (("one", True, b, "k"), ("one", -1, b, "k"), ("one", 0, b, ""), ("", 0, b, "k"),
                         ("one", 0, "", "k"), ("one", 2**53, b, "k"), (None, 0, b, "k")):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    compare_and_append(db, *args)
            compare_and_append(db, "one", 0, b, "shared-key")
            with self.assertRaises(StateConflict):
                compare_and_append(db, "two", 0, b, "shared-key")
            with self.assertRaises(StateConflict):
                compare_and_append(db, "missing", 0, b, "new-key")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
            self.assertFalse(db.in_transaction)
        finally:
            db.close()


class BlobAuditTest(unittest.TestCase):
    """T017/T018."""

    def test_t017_special_files_are_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            digest = hashlib.sha256(b"x").hexdigest()
            os.mkfifo(store.blobs / digest)
            outcome = []

            def read():
                try:
                    store.read(digest)
                except Exception as exc:
                    outcome.append(type(exc))
            thread = threading.Thread(target=read, daemon=True)
            thread.start()
            thread.join(5)
            self.assertEqual(outcome, [BlobIntegrityError], "a planted FIFO must not block or be read")
            other = hashlib.sha256(b"y").hexdigest()
            (store.blobs / other).mkdir()
            with self.assertRaises(BlobIntegrityError):
                store.read(other)

    def test_t017_truncated_empty_and_extended_sealed_blobs_are_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            empty = store.seal(store.stage(b""))
            self.assertEqual(store.read(empty), b"")
            digest = store.seal(store.stage(b"complete blob bytes"))
            path = store.blobs / digest
            os.chmod(path, 0o600)
            for mutated in (b"complete blob", b"complete blob bytes!", b""):
                path.write_bytes(mutated)
                with self.subTest(mutated=mutated), self.assertRaises(BlobIntegrityError):
                    store.read(digest)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                store.read(digest)

    def test_t017_sealed_files_are_read_only_and_bad_stage_inputs_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            store = BlobStore(Path(temp) / "store")
            digest = store.seal(store.stage(b"immutable"))
            self.assertEqual((store.blobs / digest).stat().st_mode & 0o222, 0)
            for data in ("text", bytearray(b"x"), None):
                with self.subTest(data=data), self.assertRaises(ValueError):
                    store.stage(data)
            staged = store.stage(b"abc")
            for bad in (replace(staged, digest="0" * 64), replace(staged, length=99), replace(staged, length=-1)):
                with self.subTest(bad=bad), self.assertRaises((BlobIntegrityError, ValueError)):
                    store.seal(bad)
            self.assertEqual(store.seal(staged), staged.digest)

    def test_t018_missing_blob_after_commit_holds_notification_and_replay_still_idempotent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db, store = open_store(root / "s.db"), BlobStore(root / "blobs")
            try:
                initialize_state(db, "task", put_record(db, SNAPSHOT % b"a"))
                digest = store.seal(store.stage(b"payload"))
                sequence = commit_blob_effect(db, store, "task", 0, digest, "op", "notice")
                os.chmod(store.blobs / digest, 0o600)
                (store.blobs / digest).unlink()
                sent = []
                with self.assertRaises(FileNotFoundError):
                    dispatch_pending(db, store, lambda *args: sent.append(args))
                self.assertEqual(sent, [])
                self.assertEqual(db.execute("SELECT delivered FROM outbox").fetchone()[0], 0)
                with self.assertRaises(FileNotFoundError):  # replay verifies the blob rather than trusting the row
                    commit_blob_effect(db, store, "task", 0, digest, "op", "notice")
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
                self.assertEqual(sequence, 1)
            finally:
                db.close()

    def test_t018_changed_blob_or_notice_conflicts_and_failed_commit_rolls_back_every_row(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db, store = open_store(root / "s.db"), BlobStore(root / "blobs")
            try:
                initialize_state(db, "task", put_record(db, SNAPSHOT % b"a"))
                first = store.seal(store.stage(b"one"))
                second = store.seal(store.stage(b"two"))
                commit_blob_effect(db, store, "task", 0, first, "op", "notice")
                with self.assertRaises(StateConflict):
                    commit_blob_effect(db, store, "task", 0, second, "op", "notice")
                with self.assertRaises(sqlite3.IntegrityError):  # same stable key, different logical effect
                    commit_blob_effect(db, store, "task", 1, second, "op-2", "notice")
                self.assertEqual(db.execute("SELECT version FROM states").fetchone()[0], 1)
                for table in ("events", "blob_refs", "outbox"):
                    self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 1)
                for bad in ((-1, "op-3", "n3"), (1, "", "n3"), (1, "op-3", "")):
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        commit_blob_effect(db, store, "task", bad[0], second, bad[1], bad[2])
                self.assertFalse(db.in_transaction)
            finally:
                db.close()


class ControllerAuditBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.db = open_store(root / "state.db")
        self.addCleanup(self.db.close)
        self.store = BlobStore(root / "blobs")
        self.gateway = FakeGateway()
        self.proposal = (REFERENCE / "fake-proposal.patch").read_bytes()
        self.attempt = FakeAttempt(self.store, self.gateway, self.proposal)
        self.seeds = {name: bytes([n]) * 32 for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: ed25519_public_key_from_private(seed) for name, seed in self.seeds.items()}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}
        grant = {"repository": "fixture", "base": BASE, "ref": "refs/heads/main", "target": "linux-x86_64",
                 "read_scope": ["next_integer.py"], "write_scope": ["next_integer.py"]}
        self.now = [100]
        self.service = SubmitController(
            self.db, repositories={"alice": {"fixture"}, "bob": {"fixture"}}, policy=self.sign("owner", "policy", policy),
            delegation=None, keys=keys, owners={"owner"}, controllers={"controller"}, controller="controller",
            sign=lambda data: ed25519_sign(self.seeds["controller"], data), release="r1",
            clock=lambda: self.now[0], fixture_grant=self.sign("owner", "fixture_grant", grant))
        self.request = {"repository": "fixture", "text": "fix it", "scope": ["next_integer.py"],
                        "criteria": ["successor"], "route": "fake"}

    def sign(self, name, purpose, body):
        return SignedDocument(body, name, ed25519_sign(self.seeds[name], signing_bytes(purpose, body)))

    def count(self, table):
        return self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


class SubmitAuditTest(ControllerAuditBase):
    """T013-T016."""

    def test_t013_same_key_with_changed_scope_route_or_repository_conflicts_and_principals_are_isolated(self):
        first = self.service.submit("alice", "k", self.request)
        for changed in ({**self.request, "route": "fake-alternate"}, {**self.request, "text": "fix it "}):
            with self.subTest(changed=changed), self.assertRaises(StateConflict):
                self.service.submit("alice", "k", changed)
        other = self.service.submit("bob", "k", self.request)  # intent keys are scoped by caller
        self.assertNotEqual(first["task"], other["task"])
        self.assertEqual(self.count("submissions"), 2)
        with self.assertRaises(LookupError):
            self.service.status("bob", first["task"])

    def test_t013_invalid_input_creates_no_rows(self):
        for principal, intent, request in (("alice", "", self.request), ("alice", "k", {**self.request, "text": ""}),
                                           ("alice", "k", {**self.request, "text": "lone \ud800 surrogate"}),
                                           ("alice", "k", {**self.request, "scope": []}),
                                           ("alice", "k", {**self.request, "scope": ["next_integer.py"] * 2}),
                                           ("alice", "k", {**self.request, "extra": 1}),
                                           ("alice", "k", [self.request]), ("", "k", self.request)):
            with self.subTest(principal=principal, intent=intent), self.assertRaises(ValueError):
                self.service.submit(principal, intent, request)
        self.assertEqual((self.count("records"), self.count("events"), self.count("submissions")), (0, 0, 0))

    def test_t014_paginated_replay_returns_each_event_once_in_order(self):
        task = self.service.submit("alice", "k", self.request)["task"]
        for n in range(5):
            self.service.steer("alice", task, f"s{n}", n, f"note {n}")
        cursor, seen = 0, []
        for _ in range(10):
            page = self.service.replay("alice", task, cursor, limit=2)
            seen += [event["sequence"] for event in page["events"]]
            cursor = page["cursor"]
            if not page["has_more"]:
                break
        self.assertEqual(seen, sorted(set(seen)))
        self.assertEqual(len(seen), 6)
        self.assertEqual(self.service.replay("alice", task, cursor)["events"], [])
        for limit in (0, -1, 1001, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.service.replay("alice", task, 0, limit=limit)

    def test_t014_foreign_and_absent_tasks_are_indistinguishable_even_with_bad_cursors(self):
        task = self.service.submit("alice", "k", self.request)["task"]
        for principal, target in (("bob", task), ("alice", "missing"), ("mallory", "missing")):
            with self.subTest(principal=principal), self.assertRaisesRegex(LookupError, "task unavailable"):
                self.service.replay(principal, target, 0)
            with self.assertRaisesRegex(LookupError, "task unavailable"):
                self.service.status(principal, target)
        for principal, target in (("bob", task), ("alice", "missing")):
            with self.assertRaisesRegex(LookupError, "task unavailable"):
                self.service.replay(principal, target, 10**6)  # beyond-head cursor must not reveal the task
        self.assertFalse(self.db.in_transaction)

    def make_later_stage(self, record_type, extra):
        """Mimic the pipeline's persisted later stages, which add fields to the same task state."""
        self.service.attempt = self.attempt
        task = self.service.submit("alice", "k", self.request)["task"]
        snapshot = self.service.status("alice", task)
        body = {**snapshot["record"]["body"], **extra}
        if record_type == "DecisionState":
            body.pop("build", None)
        digest = put_record(self.db, canonical_json({"type": record_type, "version": 1, "body": body}))
        compare_and_append(self.db, task, snapshot["version"], digest, "stage:" + task)
        return task, snapshot["version"] + 1

    def test_t015_t016_steer_amend_pause_and_cancel_keep_working_after_pipeline_stages(self):
        for record_type, extra in (("BuiltState", {"build": {"id": "b"}}),
                                   ("VerifiedState", {"build": {"id": "b"}, "verification": {"id": "v"}}),
                                   ("DecisionState", {"decision": {"status": "HOLD", "reason": "r"}})):
            with self.subTest(record_type=record_type):
                self.setUp()
                task, version = self.make_later_stage(record_type, extra)
                steered = self.service.steer("alice", task, "steer", version, "still ordinary text")
                self.assertEqual(steered["version"], version + 1)
                body = {"task": task, "expected_version": version + 1, "expected_contract_version": 1,
                        "changes": {"criteria": ["successor", "extra"]}}
                amended = self.service.amend("alice", task, "amend", version + 1, self.sign("owner", "amendment", body))
                self.assertEqual((amended["contract_version"], amended["plan_version"]), (2, 2))
                paused = self.service.pause("alice", task, "pause", version + 2)
                canceled = self.service.cancel("alice", task, "cancel", paused["version"])
                self.assertEqual(self.service.cancel("alice", task, "cancel", paused["version"]), canceled)
                state = self.service.status("alice", task)["record"]
                self.assertEqual(state["type"], record_type)
                self.assertEqual(state["body"]["lifecycle"]["status"], "canceled")
                self.assertEqual([e["kind"] for e in state["body"]["history"]],
                                 ["candidate", "text", "amendment", "pause", "cancel"])

    def test_t015_wrong_purpose_owner_signature_does_not_amend(self):
        task = self.service.submit("alice", "k", self.request)["task"]
        body = {"task": task, "expected_version": 0, "expected_contract_version": 1, "changes": {"criteria": ["x"]}}
        for purpose in ("continuation", "policy", "fixture_grant"):
            with self.subTest(purpose=purpose), self.assertRaises(ValueError):
                self.service.amend("alice", task, "a", 0, self.sign("owner", purpose, body))
        with self.assertRaises(ValueError):
            self.service.amend("alice", task, "a", 0, self.sign("owner", "amendment", {**body, "task": "other"}))
        with self.assertRaises(ValueError):  # same value is not an amendment
            self.service.amend("alice", task, "a", 0, self.sign("owner", "amendment", {**body, "changes": {"criteria": ["successor"]}}))
        with self.assertRaises(ValueError):  # exactly one field per amendment
            self.service.amend("alice", task, "a", 0, self.sign("owner", "amendment", {**body, "changes": {"criteria": ["x"], "scope": ["next_integer.py"]}}))
        self.assertEqual((self.service.status("alice", task)["version"], self.count("events")), (0, 1))

    def test_t016_continuation_after_cancel_opens_a_new_generation_and_old_epochs_stay_fenced(self):
        submitted = self.service.submit("alice", "k", self.request)
        task, old = submitted["task"], submitted["epoch"]

        def continuation(version, previous, epoch, deadline="1970-01-01T00:10:00Z"):
            body = {"task": task, "expected_version": version, "previous_epoch": previous, "epoch": epoch,
                    "deadline": deadline, "max_actions": 3}
            return self.sign("owner", "continuation", body)
        self.service.continue_epoch("alice", task, "c1", 0, continuation(0, old, "epoch-1"))
        self.service.cancel("alice", task, "cancel", 1)
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        self.service.continue_epoch("alice", task, "c2", 2, continuation(2, "epoch-1", "epoch-2"))
        self.assertTrue(self.service.is_epoch_current("alice", task, "epoch-2", 2))
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-2", 1))
        self.assertFalse(self.service.is_epoch_current("alice", task, old, 0))
        self.service.pause("alice", task, "pause", 3)
        with self.assertRaises(ValueError):  # a retired epoch name cannot come back
            self.service.continue_epoch("alice", task, "c3", 4, continuation(4, "epoch-2", "epoch-1"))
        with self.assertRaises(ValueError):  # deadline must be strictly in the future of the trusted clock
            self.service.continue_epoch("alice", task, "c3", 4, continuation(4, "epoch-2", "epoch-3", "1970-01-01T00:01:40Z"))
        with self.assertRaises(ValueError):  # stale previous epoch
            self.service.continue_epoch("alice", task, "c3", 4, continuation(4, "epoch-1", "epoch-3"))
        self.assertEqual(self.service.status("alice", task)["version"], 4)
        self.assertTrue(self.service.status("alice", task)["record"]["body"]["lifecycle"]["retired"][:2] == [old, "epoch-1"])


class FakeAttemptAuditTest(ControllerAuditBase):
    """T021."""

    def test_candidate_patch_digest_is_the_pinned_digest_and_modes_are_denied_before_any_row(self):
        self.service.attempt = self.attempt
        for mode in ("Standard", "", None, 1, "extreme", "high"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.service.submit("alice", "k", self.request, mode=mode)
        self.assertEqual((self.count("submissions"), self.count("records"), self.gateway.dispatch_count), (0, 0, 0))
        result = self.service.submit("alice", "k", self.request)
        self.assertEqual(result["candidate"]["patch"], PATCH_SHA256)
        self.assertEqual(self.store.read(PATCH_SHA256), self.proposal)
        self.assertEqual(result["candidate"]["base"], BASE)
        self.assertEqual(self.count("candidates"), 1)
        # A distinct intent is a distinct task with its own candidate record but the same content-addressed blob.
        second = self.service.submit("alice", "k2", self.request)
        self.assertNotEqual(second["task"], result["task"])
        self.assertEqual(second["candidate"]["patch"], PATCH_SHA256)
        self.assertEqual(len(list(self.store.blobs.iterdir())), 1)

    def test_proposal_must_be_the_pinned_patch_and_gateway_the_fake(self):
        for gateway, proposal in ((self.gateway, self.proposal + b"\n"), (object(), self.proposal), (self.gateway, "text")):
            with self.subTest(proposal=type(proposal)), self.assertRaises(ValueError):
                FakeAttempt(self.store, gateway, proposal)

    def test_canceled_or_paused_task_gets_no_attempt_and_no_dispatch(self):
        for action in ("cancel", "pause"):
            with self.subTest(action=action):
                self.setUp()
                task = self.service.submit("alice", "k", self.request)["task"]
                getattr(self.service, action)("alice", task, action, 0)
                with self.assertRaises(ValueError):
                    self.attempt.create(self.service, "alice", task)
                self.assertEqual((self.gateway.dispatch_count, self.count("candidates"), self.count("blob_refs")), (0, 0, 0))

    def test_foreign_principal_cannot_create_or_read_a_candidate(self):
        task = self.service.submit("alice", "k", self.request)["task"]
        with self.assertRaises(LookupError):
            self.attempt.create(self.service, "bob", task)
        self.assertEqual((self.gateway.dispatch_count, self.count("candidates")), (0, 0))

    def test_steering_before_the_attempt_does_not_change_the_candidate_identity(self):
        task = self.service.submit("alice", "k", self.request)["task"]
        self.service.steer("alice", task, "s", 0, "hello")
        candidate = self.attempt.create(self.service, "alice", task)
        self.assertEqual(candidate["patch"], PATCH_SHA256)
        state = self.service.status("alice", task)
        self.assertEqual(state["record"]["type"], "CandidateState")
        self.assertEqual([entry["kind"] for entry in state["record"]["body"]["history"]], ["text", "candidate"])
        self.assertEqual(self.service.complete_fake_attempt("alice", task, "done", state["version"])["version"], state["version"] + 1)
        with self.assertRaises(StateConflict):
            self.service.complete_fake_attempt("alice", task, "done-again", state["version"] + 1)


class StreamAuditTest(unittest.TestCase):
    """T019/T020 through StreamAssembler.process, the controller's only tool-execution entry point."""

    def setUp(self):
        self.binding = resolve_binding("task", "epoch", "release", "solver")
        self.start, self.action, self.terminal = FakeGateway().emit(self.binding, "tool", "inv")
        self.calls = []

    def process(self, events, binding=None):
        return StreamAssembler().process(binding or self.binding, events, lambda item: self.calls.append(item) or "ok")

    def test_every_broken_stream_has_zero_tool_executions(self):
        part = replace(self.action, kind="action_part")
        half = self.action.payload[:20]
        streams = {
            "truncated fragments": (self.start, replace(part, payload=half), self.terminal),
            "unterminated fragments": (self.start, replace(part, payload=self.action.payload)),
            "duplicate native id": (self.start, replace(part, payload=half),
                                    replace(part, payload=self.action.payload[20:]), self.terminal),
            "mixed text and action": (self.start, self.action, replace(self.action, kind="text", event_id="t"), self.terminal),
            "text then action": (self.start, replace(self.action, kind="text", payload=b"hi"),
                                 replace(self.action, event_id="a2"), self.terminal),
            "missing start": (self.action, self.terminal),
            "second start": (self.start, replace(self.start, event_id="s2"), self.action, self.terminal),
            "terminal before content": (self.start, self.terminal, self.action),
            "empty content": (self.start, self.terminal),
            "unknown kind": (self.start, replace(self.action, kind="tool_call"), self.terminal),
            "event after terminal": (self.start, self.action, self.terminal, replace(self.action, event_id="late")),
            "empty fragment": (self.start, replace(part, payload=b""), self.terminal),
            "wrong action name": (self.start, replace(self.action, payload=self.action.payload.replace(b"fixture.echo", b"shell.run")), self.terminal),
            "extra argument": (self.start, replace(self.action, payload=self.action.payload.replace(b'"value":"hello"', b'"value":"hello","cmd":"x"')), self.terminal),
            "non-event object": (self.start, object(), self.terminal),
            "too many events": (self.start, *[replace(part, event_id=f"p{n}", payload=b" ") for n in range(130)], self.terminal),
            "start with payload": (replace(self.start, payload=b'{"x":1}'), self.action, self.terminal),
            "non-printable id": (self.start, replace(self.action, event_id="bad\nid"), self.terminal),
            "non-ascii response id": (replace(self.start, response_id="ré"), replace(self.action, response_id="ré"),
                                      replace(self.terminal, response_id="ré")),
        }
        for label, stream in streams.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.process(stream)
        self.assertEqual(self.calls, [])

    def test_text_only_and_other_roles_cannot_execute_actions(self):
        for role in ROLES:
            binding = resolve_binding("task", "epoch", "release", role, {"solver": "fake-alternate"})
            if (role, binding.route) == ("solver", "fake"):
                continue
            with self.subTest(role=role), self.assertRaises(ValueError):
                self.process((self.start, self.action, self.terminal), binding)
        self.assertEqual(self.calls, [])

    def test_valid_action_executes_once_and_fragmented_text_assembles_in_order(self):
        assembler = StreamAssembler()
        for _ in range(3):
            result = assembler.process(self.binding, (self.start, self.action, self.terminal),
                                       lambda item: self.calls.append(item) or "ok")
        self.assertEqual((len(self.calls), result.output), (1, "ok"))
        binding = resolve_binding("task", "epoch", "release", "proposer")
        start, text, terminal = FakeGateway().emit(binding, "text", "inv")
        pieces = (start, replace(text, event_id="t1", payload=b"offline "), replace(text, event_id="t2", payload=b"fixture response"), terminal)
        parsed = assemble(binding, pieces)
        self.assertIsInstance(parsed, ValidatedText)
        self.assertEqual((parsed.text, parsed.event_ids), ("offline fixture response", tuple(e.event_id for e in pieces)))
        self.assertEqual(assembler.process(binding, pieces, lambda item: self.calls.append(item)), parsed)
        self.assertEqual(len(self.calls), 1)

    def test_a_replayed_native_response_with_a_different_action_is_rejected_without_execution(self):
        assembler = StreamAssembler()
        assembler.process(self.binding, (self.start, self.action, self.terminal), lambda item: self.calls.append(item))
        other = replace(self.action, payload=self.action.payload.replace(b"hello", b"world"))
        with self.assertRaises(ValueError):
            assembler.process(self.binding, (self.start, other, self.terminal), lambda item: self.calls.append(item))
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(ValueError):
            assembler.process(self.binding, (self.start, self.action, self.terminal), None)  # a missing callback is denied
        self.assertEqual(len(self.calls), 1)


if __name__ == "__main__":
    unittest.main()
