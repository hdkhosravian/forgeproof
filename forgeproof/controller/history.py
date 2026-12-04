"""Atomic fixture task history and prospective contract transitions."""
import hashlib
import math

from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.storage.sqlite import StateConflict, compare_and_append_in_transaction, put_record, read_record


def deadline_seconds(value):
    """Parse the fixture's explicit second-precision UTC deadline."""
    import re
    from datetime import datetime, timezone

    if type(value) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value, re.ASCII):
        raise ValueError("deadline must be an explicit UTC timestamp")
    try:
        return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("invalid deadline") from exc


def _digest(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _initial_state(controller, task, record, evidence):
    if record["type"] in ("TaskState", "LifecycleState", "CandidateState", "BuiltState", "VerifiedState", "DecisionState"):
        state = record["body"]
        if state["task"] != task:
            raise ValueError("task state mismatch")
        return state
    if record["type"] != "SubmittedTask" or record["body"]["task"] != task:
        raise ValueError("invalid task state")
    request = evidence["admission"]["body"]["request"]
    return {"task": task, "submission": record["body"], "scope": request["scope"],
            "criteria": request["criteria"], "contract_version": 1, "plan_version": 1, "history": []}


def steer(controller, principal, task, intent, expected_version, text):
    """Append ordinary text without granting it contract authority."""
    if type(text) is not str or not text:
        raise ValueError("invalid steering text")
    return _transition(controller, principal, task, intent, expected_version,
                       {"kind": "text", "text": text}, None)


def lifecycle_action(controller, principal, task, intent, expected_version, action):
    if action not in ("pause", "cancel"):
        raise ValueError("unsupported lifecycle action")
    return _transition(controller, principal, task, intent, expected_version,
                       {"kind": action, "text": action}, None)


def complete_attempt(controller, principal, task, intent, expected_version):
    """Record ordinary completion of the synthetic fake attempt."""
    return _transition(controller, principal, task, intent, expected_version,
                       {"kind": "attempt-complete", "text": "fake attempt completed"}, None)


def amend(controller, principal, task, intent, expected_version, document, *, _in_transaction=False):
    """Apply an owner-signed scope or criteria amendment prospectively."""
    from forgeproof.authority.policy import SignedDocument

    if not isinstance(document, SignedDocument) or type(document.signature) is not bytes:
        raise ValueError("invalid amendment")
    body = parse_json(canonical_json(document.body))
    signed = SignedDocument(body, document.signer, document.signature)
    change = {"kind": "amendment", "text": "signed amendment", "body": body,
              "signer": signed.signer, "signature": signed.signature.hex()}
    return _transition(controller, principal, task, intent, expected_version, change, signed, manage_transaction=not _in_transaction)


def continue_epoch(controller, principal, task, intent, expected_version, document):
    """Start an owner-signed finite fixture epoch."""
    from forgeproof.authority.policy import SignedDocument

    if not isinstance(document, SignedDocument) or type(document.signature) is not bytes:
        raise ValueError("invalid continuation")
    body = parse_json(canonical_json(document.body))
    signed = SignedDocument(body, document.signer, document.signature)
    change = {"kind": "continuation", "text": "signed continuation", "body": body,
              "signer": signed.signer, "signature": signed.signature.hex()}
    return _transition(controller, principal, task, intent, expected_version, change, signed)


def _transition(controller, principal, task, intent, expected_version, change, amendment, *, manage_transaction=True):
    if (type(principal) is not str or not principal or type(task) is not str or not task or
            type(intent) is not str or not intent or type(expected_version) is not int or
            expected_version < 0 or expected_version >= 2**53 - 1):
        raise ValueError("invalid transition")
    request = {"principal": principal, "task": task, "expected_version": expected_version, "change": change}
    fingerprint = _digest(request)
    op = "steer:" + _digest({"principal": principal, "intent": intent})
    db = controller.connection
    if manage_transaction:
        db.execute("BEGIN IMMEDIATE")
    elif not db.in_transaction:
        raise ValueError("transaction required")
    try:
        evidence = parse_json(controller._authorized_row(principal, task)[0])
        approved = None
        if amendment is not None:
            from forgeproof.authority.policy import verify_amendment, verify_continuation, verify_policy
            verifier = verify_continuation if change["kind"] == "continuation" else verify_amendment
            verifier(amendment, controller.keys, controller.owners, controller.controllers)
            approved = verify_policy(controller.policy, controller.delegation, controller.keys, controller.owners)
            if approved["repository"] != evidence["admission"]["body"]["request"]["repository"]:
                raise ValueError("amendment policy repository mismatch")
        existing = db.execute("SELECT sequence, entity, expected_version, record_digest FROM events WHERE operation_key=?", (op,)).fetchone()
        if existing:
            previous = parse_json(read_record(db, existing[3]))
            history = previous["body"]["history"]
            if existing[1] != task or existing[2] != expected_version or not history or history[-1]["fingerprint"] != fingerprint:
                raise StateConflict("intent reused with changed transition")
            state = previous["body"]
            if manage_transaction:
                db.execute("COMMIT")
            return {"version": expected_version + 1, "sequence": existing[0],
                    "contract_version": state["contract_version"], "plan_version": state["plan_version"]}
        row = db.execute("SELECT version, record_digest FROM states WHERE entity=?", (task,)).fetchone()
        if row is None or row[0] != expected_version:
            raise StateConflict("stale or missing state")
        prior = parse_json(read_record(db, row[1]))
        state = _initial_state(controller, task, prior, evidence)
        event = {"actor": principal, "kind": change["kind"], "text": change["text"],
                 "fingerprint": fingerprint}
        if change["kind"] == "attempt-complete":
            candidate = db.execute("SELECT candidate, status FROM candidates WHERE task=?", (task,)).fetchone()
            if (candidate is None or state.get("candidate", {}).get("id") != candidate[0] or
                    candidate[1] != "RUNNING"):
                raise StateConflict("fake attempt is not running")
            db.execute("UPDATE candidates SET status='COMPLETED' WHERE task=? AND status='RUNNING'", (task,))
        if change["kind"] in ("pause", "cancel"):
            lifecycle = state.setdefault("lifecycle", {"status": "pending", "epoch": state["submission"]["epoch"],
                                                       "generation": 0, "deadline": None,
                                                       "max_actions": 0, "retired": []})
            if lifecycle["status"] == "canceled" or (change["kind"] == "pause" and lifecycle["status"] == "paused"):
                raise StateConflict("lifecycle transition already applied")
            lifecycle["status"] = "paused" if change["kind"] == "pause" else "canceled"
        if amendment is not None and change["kind"] == "amendment":
            body = amendment.body
            if (set(body) != {"task", "expected_version", "expected_contract_version", "changes"} or
                    body["task"] != task or type(body["expected_version"]) is not int or
                    body["expected_version"] != expected_version or
                    type(body["expected_contract_version"]) is not int or
                    body["expected_contract_version"] != state["contract_version"] or
                    type(body["changes"]) is not dict or len(body["changes"]) != 1):
                raise ValueError("invalid or stale amendment")
            field, values = next(iter(body["changes"].items()))
            if (field not in ("scope", "criteria") or type(values) is not list or not values or
                    any(type(value) is not str or not value for value in values) or len(set(values)) != len(values)):
                raise ValueError("invalid amendment values")
            if field == "scope" and not set(values).issubset(approved["scope"]):
                raise ValueError("scope exceeds repository policy")
            if values == state[field]:
                raise ValueError("amendment makes no change")
            state[field] = values
            state["contract_version"] += 1
            if field == "criteria":
                state["plan_version"] += 1
            event["approval"] = {"body": body, "signer": amendment.signer,
                                 "signature": amendment.signature.hex()}
        if amendment is not None and change["kind"] == "continuation":
            import re
            body = amendment.body
            lifecycle = state.setdefault("lifecycle", {"status": "pending", "epoch": state["submission"]["epoch"],
                                                       "generation": 0, "deadline": None,
                                                       "max_actions": 0, "retired": []})
            now = controller.clock()
            if type(now) not in (int, float) or not math.isfinite(now):
                raise ValueError("invalid clock reading")
            may_continue = lifecycle["status"] in ("pending", "paused", "canceled")
            if lifecycle["status"] == "active" and lifecycle["deadline"] is not None:
                may_continue = now >= deadline_seconds(lifecycle["deadline"])
            if (set(body) != {"task", "expected_version", "previous_epoch", "epoch", "deadline", "max_actions"} or
                    body["task"] != task or type(body["expected_version"]) is not int or
                    body["expected_version"] != expected_version or
                    body["previous_epoch"] != lifecycle["epoch"] or
                    type(body["epoch"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", body["epoch"], re.ASCII) or
                    body["epoch"] == lifecycle["epoch"] or body["epoch"] in lifecycle["retired"] or
                    not now < deadline_seconds(body["deadline"]) <= 2**53 - 1 or
                    type(body["max_actions"]) is not int or not 0 < body["max_actions"] <= 2**53 - 1 or
                    not may_continue):
                raise ValueError("invalid or expired continuation")
            lifecycle["retired"].append(lifecycle["epoch"])
            lifecycle.update(status="active", epoch=body["epoch"], generation=lifecycle["generation"] + 1,
                             deadline=body["deadline"], max_actions=body["max_actions"])
            event["approval"] = {"body": body, "signer": amendment.signer,
                                 "signature": amendment.signature.hex()}
        state["history"].append(event)
        # Later pipeline stages carry extra fields; keep their schema instead of inferring a candidate.
        if prior["type"] in ("BuiltState", "VerifiedState", "DecisionState"):
            record_type = prior["type"]
        else:
            record_type = "CandidateState" if "candidate" in state else ("LifecycleState" if "lifecycle" in state else "TaskState")
        raw = canonical_json({"type": record_type, "version": 1, "body": state})
        digest = put_record(db, raw)
        sequence = compare_and_append_in_transaction(db, task, expected_version, digest, op)
        if manage_transaction:
            db.execute("COMMIT")
        return {"version": expected_version + 1, "sequence": sequence,
                "contract_version": state["contract_version"], "plan_version": state["plan_version"]}
    except BaseException:
        if manage_transaction and db.in_transaction:
            db.execute("ROLLBACK")
        raise
