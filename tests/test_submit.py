"""Offline submission and request-to-repository binding."""
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.submit import SubmitController
from forgeproof.storage.sqlite import StateConflict, open_store


class SubmitTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = open_store(Path(self.temp.name) / "projection.db")
        self.private = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: key.public_key().public_bytes(serialization.Encoding.Raw,
                serialization.PublicFormat.Raw) for name, key in self.private.items()}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}
        signed = SignedDocument(policy, "owner", self.private["owner"].sign(signing_bytes("policy", policy)))
        self.service = SubmitController(self.db, repositories={"alice": {"fixture"}}, policy=signed,
                                        delegation=None, keys=keys, owners={"owner"}, controllers={"controller"},
                                        controller="controller", sign=self.private["controller"].sign, release="r1")
        self.request = {"repository": "fixture", "text": "fix it", "scope": ["next_integer.py"],
                        "criteria": ["successor"], "route": "fake"}

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_lost_ack_changed_payload_and_distinct_intent(self):
        first = self.service.submit("alice", "intent-1", self.request)
        retry = self.service.submit("alice", "intent-1", self.request)
        self.assertEqual(first, retry)
        with self.assertRaises(StateConflict):
            self.service.submit("alice", "intent-1", {**self.request, "text": "different"})
        second = self.service.submit("alice", "intent-2", self.request)
        self.assertNotEqual(first["task"], second["task"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM states").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_denials_leave_no_rows(self):
        bad = (("mallory", self.request), ("alice", {**self.request, "repository": "other"}),
               ("alice", {**self.request, "route": "live"}),
               ("alice", {**self.request, "criteria": ["replacement"]}),
               ("alice", {**self.request, "scope": ["private.py"]}))
        for principal, request in bad:
            with self.subTest(principal=principal, request=request), self.assertRaises(ValueError):
                self.service.submit(principal, "x", request)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_persisted_admission_is_signed_and_binds_context(self):
        from forgeproof.core.canonical import parse_json
        from forgeproof.storage.sqlite import read_record

        result = self.service.submit("alice", "intent-1", self.request)
        row = self.db.execute("SELECT evidence, task_id FROM submissions").fetchone()
        evidence = parse_json(row[0])
        admission = evidence["admission"]
        self.private["controller"].public_key().verify(bytes.fromhex(admission["signature"]),
                                                     signing_bytes("admission", admission["body"]))
        self.assertEqual(admission["body"]["context"]["task"], result["task"])
        self.assertEqual(admission["body"]["context"]["text"], self.request["text"])
        self.assertEqual(admission["body"]["request"]["repository"], "fixture")
        digest = self.db.execute("SELECT record_digest FROM states WHERE entity=?", (row[1],)).fetchone()[0]
        record = parse_json(read_record(self.db, digest))
        self.assertEqual(record["body"]["controller_signature"], admission["signature"])
        self.assertEqual(record["body"]["task"], result["task"])

    def test_invalid_controller_signature_rolls_back(self):
        self.service.sign = lambda _: bytes(64)
        with self.assertRaises(ValueError):
            self.service.submit("alice", "intent-1", self.request)
        for table in ("records", "states", "events", "submissions"):
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_concurrent_same_intent_and_reopen(self):
        import concurrent.futures
        import threading

        path = Path(self.temp.name) / "projection.db"
        barrier = threading.Barrier(2, timeout=5)
        def writer():
            db = open_store(path)
            try:
                service = SubmitController(db, repositories=self.service.repositories, policy=self.service.policy,
                                           delegation=None, keys=self.service.keys, owners=self.service.owners,
                                           controllers=self.service.controllers, controller="controller",
                                           sign=self.private["controller"].sign, release="r1")
                barrier.wait()
                return service.submit("alice", "same", self.request)
            finally:
                db.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = [future.result(timeout=10) for future in [pool.submit(writer), pool.submit(writer)]]
        self.assertEqual(results[0], results[1])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.db.close()
        self.db = open_store(path)
        self.service.connection = self.db
        self.assertEqual(self.service.submit("alice", "same", self.request), results[0])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM states").fetchone()[0], 1)

    def test_status_snapshot_and_foreign_denial(self):
        result = self.service.submit("alice", "status", self.request)
        snapshot = self.service.status("alice", result["task"])
        self.assertEqual((snapshot["task"], snapshot["version"]), (result["task"], 0))
        self.assertEqual(snapshot["record"]["body"]["text"], "fix it")
        self.assertGreater(snapshot["cursor"], 0)
        for principal, task in (("mallory", result["task"]), ("alice", "missing")):
            with self.subTest(principal=principal, task=task), self.assertRaisesRegex(LookupError, "task unavailable"):
                self.service.status(principal, task)
        self.service.repositories["alice"] = frozenset()
        with self.assertRaisesRegex(LookupError, "task unavailable"):
            self.service.status("alice", result["task"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_ordered_replay_and_reconnect(self):
        from forgeproof.storage.sqlite import compare_and_append

        result = self.service.submit("alice", "replay", self.request)
        task = result["task"]
        snapshot = self.service.status("alice", task)
        digest = self.db.execute("SELECT record_digest FROM states WHERE entity=?", (task,)).fetchone()[0]
        one = compare_and_append(self.db, task, 0, digest, "event-1")
        two = compare_and_append(self.db, task, 1, digest, "event-2")
        missed = self.service.replay("alice", task, snapshot["cursor"])
        self.assertEqual([e["sequence"] for e in missed["events"]], [one, two])
        self.assertEqual([e["version"] for e in missed["events"]], [1, 2])
        self.assertEqual(self.service.replay("alice", task, missed["cursor"])["events"], [])
        three = compare_and_append(self.db, task, 2, digest, "event-3")
        self.assertEqual([e["sequence"] for e in self.service.replay("alice", task, missed["cursor"])["events"]], [three])
        self.assertEqual(self.service.status("alice", task)["version"], 3)
        for cursor in (-1, True, 2**53, three + 1):
            with self.subTest(cursor=cursor), self.assertRaises(ValueError):
                self.service.replay("alice", task, cursor)
        with self.assertRaisesRegex(LookupError, "task unavailable"):
            self.service.replay("mallory", task, 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 4)

    def test_ordinary_steering_appends_history_without_contract_change(self):
        result = self.service.submit("alice", "submit", self.request)
        task = result["task"]
        update = self.service.steer("alice", task, "steer-1", 0, "Please inspect the issue")
        self.assertEqual((update["version"], update["contract_version"], update["plan_version"]), (1, 1, 1))
        self.assertEqual(self.service.steer("alice", task, "steer-1", 0, "Please inspect the issue"), update)
        with self.assertRaises(StateConflict):
            self.service.steer("alice", task, "steer-1", 0, "different")
        with self.assertRaises(StateConflict):
            self.service.steer("alice", task, "steer-2", 0, "stale")
        with self.assertRaises(LookupError):
            self.service.steer("mallory", task, "steer-3", 1, "foreign")
        snapshot = self.service.status("alice", task)
        self.assertEqual(snapshot["record"]["body"]["history"][0]["text"], "Please inspect the issue")
        self.assertEqual(snapshot["record"]["body"]["scope"], ["next_integer.py"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
