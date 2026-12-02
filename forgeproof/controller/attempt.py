"""One deterministic synthetic proposal for the pinned reference fixture."""
import hashlib
import math
import uuid

from forgeproof.authority.policy import SignedDocument, signing_bytes, verify_admission, verify_fixture_grant, verify_policy
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.routes import resolve_binding
from forgeproof.gateway.fake import FakeGateway
from forgeproof.gateway.stream import ValidatedText, assemble
from forgeproof.storage.sqlite import compare_and_append_in_transaction, put_record, read_record
from .history import _initial_state, deadline_seconds

BASE = "82f1f82aa01f327051c621e6bbb4ac0d36a72791"
PATCH_SHA256 = "bdf4b2334c7092a648fe0381a838449e473021f3733f01bb824e4d0a85a78ad3"


class FakeAttempt:
    """Only a public non-solving patch; no verifier fixture or provider access."""

    def __init__(self, store, gateway, proposal):
        if not isinstance(gateway, FakeGateway) or type(proposal) is not bytes or hashlib.sha256(proposal).hexdigest() != PATCH_SHA256:
            raise ValueError("unexpected fake proposal")
        self.store, self.gateway, self.proposal = store, gateway, proposal

    def create(self, controller, principal, task):
        db = controller.connection
        if db.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise ValueError("foreign keys disabled")
        db.execute("BEGIN IMMEDIATE")
        try:
            evidence = parse_json(controller._authorized_row(principal, task)[0])
            signed = evidence.get("fixture_grant")
            if type(signed) is not dict or set(signed) != {"body", "signer", "signature"}:
                raise ValueError("missing owner fixture grant")
            grant = SignedDocument(signed["body"], signed["signer"], bytes.fromhex(signed["signature"]))
            admission_data = evidence["admission"]
            admission = SignedDocument(admission_data["body"], admission_data["signer"], bytes.fromhex(admission_data["signature"]))
            verify_admission(admission, controller.keys, controller.owners, controller.controllers)
            policy = verify_policy(controller.policy, controller.delegation, controller.keys, controller.owners)
            request = evidence["admission"]["body"]["request"]
            grant_body = verify_fixture_grant(grant, controller.keys, controller.owners, controller.controllers, policy, request)
            grant_digest = hashlib.sha256(canonical_json(signed)).hexdigest()
            context = admission.body["context"]
            if (context.get("fixture_grant_digest") != grant_digest or context.get("task") != task or
                    context.get("principal") != principal or
                    admission.body["policy_digest"] != hashlib.sha256(signing_bytes("policy", policy)).hexdigest() or
                    request["criteria"] != policy["criteria"] or grant_body["base"] != BASE or grant_body["ref"] != "refs/heads/main" or
                    grant_body["target"] != "linux-x86_64" or "next_integer.py" not in request["scope"]):
                raise ValueError("fixture grant does not cover proposal")
            row = db.execute("SELECT version, record_digest FROM states WHERE entity=?", (task,)).fetchone()
            if row is None:
                raise LookupError("task unavailable")
            state = _initial_state(controller, task, parse_json(read_record(db, row[1])), evidence)
            original = state["submission"]
            if (any(context.get(field) != original[field] for field in ("task", "principal", "epoch", "release", "route", "text")) or
                    original["repository"] != request["repository"] or
                    original["policy_digest"] != admission.body["policy_digest"] or
                    original["controller_signature"] != admission.signature.hex()):
                raise ValueError("admission does not match task")
            if "next_integer.py" not in state["scope"]:
                raise ValueError("current scope excludes proposal")
            existing = db.execute("SELECT candidate, patch, base FROM candidates WHERE task=?", (task,)).fetchone()
            if existing:
                if (state.get("candidate") != {"id": existing[0], "patch": existing[1], "base": existing[2]} or
                        existing[1] != PATCH_SHA256 or self.store.read(existing[1]) != self.proposal or existing[2] != BASE):
                    raise ValueError("candidate identity mismatch")
                db.execute("COMMIT")
                return {"id": existing[0], "patch": existing[1], "base": existing[2]}
            if "candidate" in state:
                raise ValueError("candidate projection is incomplete")
            lifecycle = state.setdefault("lifecycle", {"status": "pending", "epoch": state["submission"]["epoch"],
                                                       "generation": 0, "deadline": None,
                                                       "max_actions": 0, "retired": []})
            if lifecycle["status"] == "active":
                now = controller.clock()
                if type(now) not in (int, float) or not math.isfinite(now) or now >= deadline_seconds(lifecycle["deadline"]):
                    raise ValueError("task is not eligible for fake attempt")
            elif lifecycle["status"] != "pending":
                raise ValueError("task is not eligible for fake attempt")
            binding = resolve_binding(task, lifecycle["epoch"], state["submission"]["release"], "solver",
                                      {"solver": state["submission"]["route"]})
            events = self.gateway.emit(binding, "text", "candidate-" + task)
            result = assemble(binding, events)
            if not isinstance(result, ValidatedText) or result.text != "offline fixture response":
                raise ValueError("unexpected fake response")
            patch = self.store.seal(self.store.stage(self.proposal))
            if patch != PATCH_SHA256 or self.store.read(patch) != self.proposal:
                raise ValueError("patch identity mismatch")
            candidate = {"id": uuid.uuid4().hex, "patch": patch, "base": BASE}
            state["candidate"] = candidate
            state["history"].append({"actor": "fake", "kind": "candidate", "text": "synthetic proposal",
                                     "fingerprint": hashlib.sha256(canonical_json(candidate)).hexdigest()})
            record = {"type": "CandidateState", "version": 1, "body": state}
            digest = put_record(db, canonical_json(record))
            sequence = compare_and_append_in_transaction(db, task, row[0], digest, "candidate:" + task)
            db.execute("INSERT INTO blob_refs VALUES (?, ?, ?)", (sequence, patch, len(self.proposal)))
            db.execute("INSERT INTO candidates(task, candidate, event_sequence, patch, base, native_response) VALUES (?, ?, ?, ?, ?, ?)",
                       (task, candidate["id"], sequence, patch, BASE, result.response_id))
            db.execute("COMMIT")
            return candidate
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
