"""Fixture submission with transactional intent deduplication."""
import hashlib
import math
import time
import uuid

from forgeproof.authority.policy import admit, verify_policy
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.routes import resolve_binding
from forgeproof.storage.sqlite import StateConflict, initialize_state, put_record


class SubmitController:
    """The caller and grants are supplied by a trusted local boundary, not the request."""

    def __init__(self, connection, *, repositories, policy, delegation, keys, owners,
                 controllers, controller, sign, release, clock=time.time, fixture_grant=None, attempt=None, pipeline=None):
        self.connection = connection
        self.repositories = {principal: frozenset(values) for principal, values in repositories.items()}
        self.policy, self.delegation, self.keys, self.owners = policy, delegation, keys, owners
        self.controllers, self.controller, self.sign, self.release = controllers, controller, sign, release
        self.clock = clock
        self.fixture_grant = fixture_grant
        self.attempt = attempt
        self.pipeline = pipeline

    def submit(self, principal, intent, request, *, mode="standard"):
        if type(mode) is not str or mode != "standard":
            raise ValueError("unsupported execution mode")
        if self.attempt is not None and self.fixture_grant is None:
            raise ValueError("fake attempt requires an owner fixture grant")
        if (type(principal) is not str or not principal or type(intent) is not str or not intent or
                type(request) is not dict or set(request) != {"repository", "text", "scope", "criteria", "route"}):
            raise ValueError("invalid submission")
        # Snapshot mutable inputs before any admission or storage decision.
        request = parse_json(canonical_json(request))
        if (type(request["repository"]) is not str or type(request["text"]) is not str or not request["text"] or
                request["repository"] not in self.repositories.get(principal, frozenset())):
            raise ValueError("repository not authorized")
        approved = verify_policy(self.policy, self.delegation, self.keys, self.owners)
        if (request["repository"] != approved["repository"] or request["criteria"] != approved["criteria"] or
                type(request["scope"]) is not list or not request["scope"] or
                any(type(path) is not str for path in request["scope"]) or
                len(set(request["scope"])) != len(request["scope"]) or
                not set(request["scope"]).issubset(approved["scope"])):
            raise ValueError("request exceeds approved policy")
        # Reject unqualified routes before allocating an intent or signing anything.
        resolve_binding("pending", "pending", self.release, "solver", {"solver": request["route"]})
        payload = {"principal": principal, "request": request,
                   "policy": approved, "policy_signer": self.policy.signer,
                   "policy_signature": self.policy.signature.hex(), "release": self.release}
        grant = None
        if self.fixture_grant is not None:
            from forgeproof.authority.policy import verify_fixture_grant
            grant = verify_fixture_grant(self.fixture_grant, self.keys, self.owners, self.controllers, approved, request)
            payload["fixture_grant"] = {"body": grant, "signer": self.fixture_grant.signer,
                                        "signature": self.fixture_grant.signature.hex()}
        fingerprint = hashlib.sha256(b"forgeproof.submit.v1\0" + canonical_json(payload)).hexdigest()
        connection = self.connection
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise ValueError("foreign keys disabled")
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute("SELECT fingerprint, response FROM submissions WHERE principal=? AND intent=?",
                                     (principal, intent)).fetchone()
            if row:
                if row[0] != fingerprint:
                    raise StateConflict("intent reused with changed request")
                connection.execute("COMMIT")
                return self._with_attempt(principal, parse_json(row[1]))
            task = uuid.uuid4().hex
            epoch = uuid.uuid4().hex
            binding = resolve_binding(task, epoch, self.release, "solver", {"solver": request["route"]})
            scope_request = {name: request[name] for name in ("repository", "scope", "criteria")}
            context = {"principal": principal, "intent": intent, "task": task, "epoch": epoch,
                       "release": self.release, "route": binding.route, "text": request["text"]}
            if grant is not None:
                context["fixture_grant_digest"] = hashlib.sha256(canonical_json(payload["fixture_grant"])).hexdigest()
            admission = admit(self.policy, self.delegation, self.keys, self.owners, self.controllers,
                              scope_request, self.controller, self.sign, context=context)
            body = {"task": task, "principal": principal, "repository": request["repository"],
                    "text": request["text"], "epoch": epoch, "release": self.release,
                    "route": binding.route, "policy_digest": admission.body["policy_digest"],
                    "controller_signature": admission.signature.hex()}
            digest = put_record(connection, canonical_json({"type": "SubmittedTask", "version": 1, "body": body}))
            initialize_state(connection, task, digest)
            op = hashlib.sha256(canonical_json({"principal": principal, "intent": intent})).hexdigest()
            connection.execute("INSERT INTO events(entity, expected_version, version, record_digest, operation_key) VALUES (?, -1, 0, ?, ?)",
                               (task, digest, "submit:" + op))
            response = {"task": task, "epoch": epoch, "release": self.release, "route": binding.route}
            def envelope(document):
                if document is None:
                    return None
                return {"body": document.body, "signer": document.signer,
                        "signature": document.signature.hex()}
            evidence = {"policy": envelope(self.policy), "delegation": envelope(self.delegation),
                        "admission": envelope(admission)}
            if grant is not None:
                evidence["fixture_grant"] = payload["fixture_grant"]
            connection.execute("INSERT INTO submissions VALUES (?, ?, ?, ?, ?, ?)",
                               (principal, intent, fingerprint, task, canonical_json(response),
                                canonical_json(evidence)))
            connection.execute("COMMIT")
            return self._with_attempt(principal, response)
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise

    def _with_attempt(self, principal, response):
        if self.attempt is None:
            return response
        candidate = self.attempt.create(self, principal, response["task"])
        out = {**response, "candidate": candidate}
        if self.pipeline is not None:
            out["pipeline"] = self.pipeline.run_for_task(self, principal, response["task"])
        return out

    def recover_task(self, principal, task):
        """Resume an interrupted task from its latest committed SQLite stage through build, verify, and publish/hold."""
        if self.pipeline is None:
            raise ValueError("pipeline unavailable")
        return self.pipeline.run_for_task(self, principal, task)

    def _authorized_row(self, principal, task):
        """Resolve access without distinguishing an absent task from a foreign one."""
        if type(principal) is not str or type(task) is not str:
            raise LookupError("task unavailable")
        row = self.connection.execute(
            "SELECT evidence FROM submissions WHERE principal=? AND task_id=?", (principal, task)
        ).fetchone()
        if row is None:
            raise LookupError("task unavailable")
        evidence = parse_json(row[0])
        repository = evidence["admission"]["body"]["request"]["repository"]
        if repository not in self.repositories.get(principal, frozenset()):
            raise LookupError("task unavailable")
        return row

    def status(self, principal, task):
        """Return a consistent authorized snapshot with its latest event cursor."""
        from forgeproof.storage.sqlite import read_record

        db = self.connection
        db.execute("BEGIN")
        try:
            self._authorized_row(principal, task)
            row = db.execute("SELECT version, record_digest FROM states WHERE entity=?", (task,)).fetchone()
            if row is None:
                raise LookupError("task unavailable")
            record = parse_json(read_record(db, row[1]))
            cursor = db.execute("SELECT COALESCE(MAX(sequence), 0) FROM events WHERE entity=?", (task,)).fetchone()[0]
            db.execute("COMMIT")
            return {"task": task, "version": row[0], "record": record, "cursor": cursor}
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    @staticmethod
    def _compact_event_record(record):
        """Compact per-event snapshot by retaining only the latest history delta so frames stay bounded."""
        if type(record) is not dict or type(record.get("body")) is not dict:
            return record
        body = record["body"]
        history = body.get("history")
        if not isinstance(history, list) or len(history) <= 1:
            return record
        compact_body = {k: v for k, v in body.items() if k != "history"}
        compact_body["history"] = [history[-1]]
        compact_body["history_len"] = len(history)
        return {**record, "body": compact_body}

    def replay(self, principal, task, cursor, *, limit=None, max_bytes=48000, compact=False):
        """Return bounded, paginated committed events after an authorized cursor."""
        from forgeproof.storage.sqlite import read_record

        if type(cursor) is not int or cursor < 0 or cursor > 2**53 - 1:
            raise ValueError("invalid cursor")
        if limit is not None and (type(limit) is not int or limit <= 0 or limit > 1000):
            raise ValueError("invalid replay limit")
        if type(max_bytes) is not int or max_bytes < 1024:
            raise ValueError("invalid replay max_bytes")
        db = self.connection
        db.execute("BEGIN")
        try:
            self._authorized_row(principal, task)
            head = db.execute("SELECT COALESCE(MAX(sequence), 0) FROM events WHERE entity=?", (task,)).fetchone()[0]
            if cursor > head:
                raise ValueError("cursor is ahead of task")
            rows = db.execute(
                "SELECT sequence, version, record_digest FROM events WHERE entity=? AND sequence>? ORDER BY sequence",
                (task, cursor),
            ).fetchall()
            events = []
            used_bytes = 64
            has_more = False
            for idx, (seq, version, digest) in enumerate(rows):
                if limit is not None and len(events) >= limit:
                    has_more = True
                    break
                raw_rec = parse_json(read_record(db, digest))
                event_obj = {"sequence": seq, "version": version, "record": raw_rec}
                encoded_len = len(canonical_json(event_obj))
                if compact or (used_bytes + encoded_len > max_bytes):
                    compacted = self._compact_event_record(raw_rec)
                    event_obj = {"sequence": seq, "version": version, "record": compacted}
                    encoded_len = len(canonical_json(event_obj))
                if events and used_bytes + encoded_len > max_bytes:
                    has_more = True
                    break
                events.append(event_obj)
                used_bytes += encoded_len
            if not has_more and len(events) < len(rows):
                has_more = True
            db.execute("COMMIT")
            return {
                "events": events,
                "cursor": events[-1]["sequence"] if events else cursor,
                "has_more": has_more,
            }
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def steer(self, principal, task, intent, expected_version, text):
        """Append ordinary, non-authoritative steering text."""
        from .history import steer
        return steer(self, principal, task, intent, expected_version, text)

    def amend(self, principal, task, intent, expected_version, document):
        """Apply an owner-signed prospective amendment."""
        from .history import amend
        return amend(self, principal, task, intent, expected_version, document)

    def pause(self, principal, task, intent, expected_version):
        """Pause the offline task and fence its current fake epoch."""
        from .history import lifecycle_action
        return lifecycle_action(self, principal, task, intent, expected_version, "pause")

    def cancel(self, principal, task, intent, expected_version):
        """Cancel the offline task and fence its current fake epoch."""
        from .history import lifecycle_action
        return lifecycle_action(self, principal, task, intent, expected_version, "cancel")

    def is_epoch_current(self, principal, task, epoch, generation):
        """Check only the offline lifecycle snapshot, not an actual resource grant."""
        if type(epoch) is not str or type(generation) is not int:
            raise ValueError("invalid epoch check")
        now = self.clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError("invalid clock reading")
        snapshot = self.status(principal, task)
        state = snapshot["record"]["body"]
        lifecycle = state.get("lifecycle")
        from .history import deadline_seconds
        if not lifecycle or lifecycle["status"] != "active" or lifecycle["epoch"] != epoch or lifecycle["generation"] != generation:
            return False
        try:
            return now < deadline_seconds(lifecycle["deadline"])
        except ValueError:
            return False

    def continue_epoch(self, principal, task, intent, expected_version, document):
        """Start a new owner-authorized finite offline epoch."""
        from .history import continue_epoch
        return continue_epoch(self, principal, task, intent, expected_version, document)

    def complete_fake_attempt(self, principal, task, intent, expected_version):
        """Record ordinary completion of the synthetic fake attempt."""
        from .history import complete_attempt
        return complete_attempt(self, principal, task, intent, expected_version)
