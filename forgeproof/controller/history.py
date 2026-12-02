"""Atomic fixture task history and prospective contract transitions."""
import hashlib

from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.storage.sqlite import StateConflict, compare_and_append_in_transaction, put_record, read_record


def _digest(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _initial_state(controller, task, record, evidence):
    if record["type"] == "TaskState":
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


def _transition(controller, principal, task, intent, expected_version, change, amendment):
    if (type(principal) is not str or not principal or type(task) is not str or not task or
            type(intent) is not str or not intent or type(expected_version) is not int or
            expected_version < 0 or expected_version >= 2**53 - 1):
        raise ValueError("invalid transition")
    request = {"principal": principal, "task": task, "expected_version": expected_version, "change": change}
    fingerprint = _digest(request)
    op = "steer:" + _digest({"principal": principal, "intent": intent})
    db = controller.connection
    db.execute("BEGIN IMMEDIATE")
    try:
        evidence = parse_json(controller._authorized_row(principal, task)[0])
        existing = db.execute("SELECT sequence, entity, expected_version, record_digest FROM events WHERE operation_key=?", (op,)).fetchone()
        if existing:
            previous = parse_json(read_record(db, existing[3]))
            history = previous["body"]["history"]
            if existing[1] != task or existing[2] != expected_version or not history or history[-1]["fingerprint"] != fingerprint:
                raise StateConflict("intent reused with changed transition")
            state = previous["body"]
            db.execute("COMMIT")
            return {"version": expected_version + 1, "sequence": existing[0],
                    "contract_version": state["contract_version"], "plan_version": state["plan_version"]}
        row = db.execute("SELECT version, record_digest FROM states WHERE entity=?", (task,)).fetchone()
        if row is None or row[0] != expected_version:
            raise StateConflict("stale or missing state")
        state = _initial_state(controller, task, parse_json(read_record(db, row[1])), evidence)
        state["history"].append({"actor": principal, "kind": change["kind"], "text": change["text"],
                                 "fingerprint": fingerprint})
        raw = canonical_json({"type": "TaskState", "version": 1, "body": state})
        digest = put_record(db, raw)
        sequence = compare_and_append_in_transaction(db, task, expected_version, digest, op)
        db.execute("COMMIT")
        return {"version": expected_version + 1, "sequence": sequence,
                "contract_version": state["contract_version"], "plan_version": state["plan_version"]}
    except BaseException:
        db.execute("ROLLBACK")
        raise
