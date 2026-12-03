"""Offline submission and request-to-repository binding."""
import tempfile
import unittest
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign, ed25519_verify
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.controller.submit import SubmitController
from forgeproof.storage.sqlite import StateConflict, open_store


class SubmitTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = open_store(Path(self.temp.name) / "projection.db")
        class _Pub:
            def __init__(self, pub):
                self._pub = pub
            def verify(self, sig, msg):
                ed25519_verify(self._pub, sig, msg)
        class _Signer:
            def __init__(self, seed):
                self._seed = seed
                self._pub = ed25519_public_key_from_private(seed)
            def sign(self, data):
                return ed25519_sign(self._seed, data)
            def public_key(self):
                return _Pub(self._pub)
        self.private = {name: _Signer(bytes([n]) * 32)
                        for n, name in enumerate(("owner", "controller"), 1)}
        keys = {name: ed25519_public_key_from_private(bytes([n]) * 32)
                for n, name in enumerate(("owner", "controller"), 1)}
        policy = {"repository": "fixture", "scope": ["next_integer.py"], "criteria": ["successor"]}
        signed = SignedDocument(policy, "owner", self.private["owner"].sign(signing_bytes("policy", policy)))
        self.service = SubmitController(self.db, repositories={"alice": {"fixture"}}, policy=signed,
                                        delegation=None, keys=keys, owners={"owner"}, controllers={"controller"},
                                        controller="controller", sign=self.private["controller"].sign, release="r1", clock=lambda: 100)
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
                                           sign=self.private["controller"].sign, release="r1", clock=lambda: 100)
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

    def test_signed_amendments_change_only_affected_versions(self):
        policy = {"repository": "fixture", "scope": ["next_integer.py", "notes.txt"], "criteria": ["successor"]}
        self.service.policy = SignedDocument(policy, "owner", self.private["owner"].sign(signing_bytes("policy", policy)))
        request = {**self.request, "scope": ["next_integer.py", "notes.txt"]}
        task = self.service.submit("alice", "submit", request)["task"]
        def signed(body, who="owner"):
            return SignedDocument(body, who, self.private[who].sign(signing_bytes("amendment", body)))
        body = {"task": task, "expected_version": 0, "expected_contract_version": 1,
                "changes": {"scope": ["next_integer.py"]}}
        approval = signed(body)
        result = self.service.amend("alice", task, "amend-1", 0, approval)
        self.assertEqual((result["version"], result["contract_version"], result["plan_version"]), (1, 2, 1))
        self.assertEqual(self.service.amend("alice", task, "amend-1", 0, approval), result)
        altered = {**body, "changes": {"scope": ["notes.txt"]}}
        with self.assertRaises(StateConflict):
            self.service.amend("alice", task, "amend-1", 0, signed(altered))
        criteria = {"task": task, "expected_version": 1, "expected_contract_version": 2,
                    "changes": {"criteria": ["successor", "boundary"]}}
        result2 = self.service.amend("alice", task, "amend-2", 1, signed(criteria))
        self.assertEqual((result2["version"], result2["contract_version"], result2["plan_version"]), (2, 3, 2))
        state = self.service.status("alice", task)["record"]["body"]
        self.assertEqual(state["scope"], ["next_integer.py"])
        self.assertEqual(state["criteria"], ["successor", "boundary"])
        self.assertEqual(len(state["history"]), 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)

    def test_amendment_denials_leave_state_unchanged(self):
        task = self.service.submit("alice", "submit", self.request)["task"]
        body = {"task": task, "expected_version": 0, "expected_contract_version": 1,
                "changes": {"criteria": ["new"]}}
        def signed(value, who="owner"):
            return SignedDocument(value, who, self.private[who].sign(signing_bytes("amendment", value)))
        widened = {**body, "changes": {"scope": ["private.py"]}}
        stale = {**body, "expected_contract_version": 0}
        tampered = SignedDocument({**body, "changes": {"criteria": ["evil"]}}, "owner", signed(body).signature)
        for document in (signed(body, "controller"), signed(widened), signed(stale), tampered):
            with self.subTest(document=document), self.assertRaises(ValueError):
                self.service.amend("alice", task, "amend", 0, document)
        with self.assertRaises(LookupError):
            self.service.amend("mallory", task, "amend", 0, signed(body))
        self.assertEqual(self.service.status("alice", task)["version"], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_competing_signed_amendments_commit_once(self):
        import concurrent.futures
        import threading

        task = self.service.submit("alice", "submit", self.request)["task"]
        path = Path(self.temp.name) / "projection.db"
        barrier = threading.Barrier(2, timeout=5)
        def writer(name):
            db = open_store(path)
            try:
                service = SubmitController(db, repositories=self.service.repositories, policy=self.service.policy,
                                           delegation=None, keys=self.service.keys, owners=self.service.owners,
                                           controllers=self.service.controllers, controller="controller",
                                           sign=self.private["controller"].sign, release="r1", clock=lambda: 100)
                body = {"task": task, "expected_version": 0, "expected_contract_version": 1,
                        "changes": {"criteria": [name]}}
                document = SignedDocument(body, "owner", self.private["owner"].sign(signing_bytes("amendment", body)))
                barrier.wait()
                try:
                    service.amend("alice", task, name, 0, document)
                    return "committed"
                except StateConflict:
                    return "conflict"
            finally:
                db.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(writer, value) for value in ("one", "two")]
            results = [future.result(timeout=10) for future in futures]
        self.assertEqual(sorted(results), ["committed", "conflict"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        snapshot = self.service.status("alice", task)
        self.assertEqual(snapshot["version"], 1)
        self.assertEqual((snapshot["record"]["body"]["contract_version"], snapshot["record"]["body"]["plan_version"]), (2, 2))

    def test_cancel_is_idempotent_and_fences_pending_epoch(self):
        result = self.service.submit("alice", "submit", self.request)
        task, old_epoch = result["task"], result["epoch"]
        self.assertFalse(self.service.is_epoch_current("alice", task, old_epoch, 0))
        canceled = self.service.cancel("alice", task, "cancel", 0)
        self.assertEqual(self.service.cancel("alice", task, "cancel", 0), canceled)
        self.assertFalse(self.service.is_epoch_current("alice", task, old_epoch, 0))
        with self.assertRaises(StateConflict):
            self.service.cancel("alice", task, "other", 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        self.assertEqual(self.service.status("alice", task)["record"]["body"]["lifecycle"]["status"], "canceled")

    def test_pause_fences_and_foreign_cancel_is_denied(self):
        result = self.service.submit("alice", "submit", self.request)
        task = result["task"]
        with self.assertRaises(LookupError):
            self.service.cancel("mallory", task, "cancel", 0)
        self.service.pause("alice", task, "pause", 0)
        self.assertFalse(self.service.is_epoch_current("alice", task, result["epoch"], 0))
        self.assertEqual(self.service.status("alice", task)["record"]["body"]["lifecycle"]["status"], "paused")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_signed_continuation_fences_old_epochs(self):
        now = [100]
        self.service.clock = lambda: now[0]
        submitted = self.service.submit("alice", "submit", self.request)
        task, old = submitted["task"], submitted["epoch"]
        def signed(body, who="owner"):
            return SignedDocument(body, who, self.private[who].sign(signing_bytes("continuation", body)))
        first = {"task": task, "expected_version": 0, "previous_epoch": old,
                 "epoch": "epoch-1", "deadline": "1970-01-01T00:03:20Z", "max_actions": 2}
        signed_first = signed(first)
        started = self.service.continue_epoch("alice", task, "continue-1", 0, signed_first)
        self.assertTrue(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        self.assertFalse(self.service.is_epoch_current("alice", task, old, 0))
        paused = self.service.pause("alice", task, "pause", 1)
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        second = {"task": task, "expected_version": 2, "previous_epoch": "epoch-1",
                  "epoch": "epoch-2", "deadline": "1970-01-01T00:02:30Z", "max_actions": 1}
        self.service.continue_epoch("alice", task, "continue-2", 2, signed(second))
        self.assertTrue(self.service.is_epoch_current("alice", task, "epoch-2", 2))
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        self.assertEqual(self.service.continue_epoch("alice", task, "continue-1", 0, signed_first), started)
        now[0] = 150
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-2", 2))
        self.service.cancel("alice", task, "cancel", 3)
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-2", 2))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 5)

    def test_continuation_rejects_bad_authority_and_bounds(self):
        self.service.clock = lambda: 100
        submitted = self.service.submit("alice", "submit", self.request)
        task = submitted["task"]
        body = {"task": task, "expected_version": 0, "previous_epoch": submitted["epoch"],
                "epoch": "epoch-1", "deadline": "1970-01-01T00:03:20Z", "max_actions": 2}
        def signed(value, who="owner"):
            return SignedDocument(value, who, self.private[who].sign(signing_bytes("continuation", value)))
        bad = (signed(body, "controller"), signed({**body, "deadline": "1970-01-01T00:01:40Z"}),
               signed({**body, "deadline": "1970-01-01T00:03:20+00:00"}), signed({**body, "deadline": 200}),
               signed({**body, "max_actions": 0}), signed({**body, "epoch": submitted["epoch"]}),
               SignedDocument({**body, "deadline": "1970-01-01T00:05:00Z"}, "owner", signed(body).signature))
        for document in bad:
            with self.subTest(document=document), self.assertRaises(ValueError):
                self.service.continue_epoch("alice", task, "continue", 0, document)
        with self.assertRaises(LookupError):
            self.service.continue_epoch("mallory", task, "continue", 0, signed(body))
        self.assertEqual(self.service.status("alice", task)["version"], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_expired_epoch_allows_signed_continuation_without_renewal(self):
        now = [100]
        self.service.clock = lambda: now[0]
        submitted = self.service.submit("alice", "submit", self.request)
        task = submitted["task"]
        first = {"task": task, "expected_version": 0, "previous_epoch": submitted["epoch"],
                 "epoch": "epoch-1", "deadline": "1970-01-01T00:01:50Z", "max_actions": 1}
        signed = lambda body: SignedDocument(body, "owner", self.private["owner"].sign(signing_bytes("continuation", body)))
        self.service.continue_epoch("alice", task, "one", 0, signed(first))
        second = {"task": task, "expected_version": 1, "previous_epoch": "epoch-1",
                  "epoch": "epoch-2", "deadline": "1970-01-01T00:02:10Z", "max_actions": 1}
        with self.assertRaises(ValueError):
            self.service.continue_epoch("alice", task, "two", 1, signed(second))
        now[0] = 110
        self.service.continue_epoch("alice", task, "two", 1, signed(second))
        self.assertFalse(self.service.is_epoch_current("alice", task, "epoch-1", 1))
        self.assertTrue(self.service.is_epoch_current("alice", task, "epoch-2", 2))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)
