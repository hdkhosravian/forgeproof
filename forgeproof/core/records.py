"""Versioned canonical record identities; identities do not grant authority."""

import hashlib
import re
from datetime import datetime

from .canonical import canonical_json, parse_json

# The initial wire profile intentionally limits records to these required fields.
# Semantics and authorization of their values belong to the owning boundary.
_SCHEMAS = {
    "BlobReference": {"entity": str, "blob": str, "length": int},
    "CandidateState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                       "contract_version": int, "plan_version": int, "history": list,
                       "lifecycle": dict, "candidate": dict},
    "BuiltState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                   "contract_version": int, "plan_version": int, "history": list,
                   "lifecycle": dict, "candidate": dict, "build": dict},
    "VerifiedState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                      "contract_version": int, "plan_version": int, "history": list,
                      "lifecycle": dict, "candidate": dict, "build": dict, "verification": dict},
    "DecisionState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                      "contract_version": int, "plan_version": int, "history": list,
                      "lifecycle": dict, "candidate": dict, "decision": dict},
    "LifecycleState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                       "contract_version": int, "plan_version": int, "history": list, "lifecycle": dict},
    "TaskState": {"task": str, "submission": dict, "scope": list, "criteria": list,
                  "contract_version": int, "plan_version": int, "history": list},
    "SubmittedTask": {"task": str, "principal": str, "repository": str, "text": str,
                      "epoch": str, "release": str, "route": str, "policy_digest": str,
                      "controller_signature": str},
    "TaskSpec": {
        "owner_signature": str, "tenant": str, "repository": str, "ref": str,
        "base": str, "target": str, "read_view": list, "write_scope": list,
        "protected_paths": list, "criteria": list, "plan": dict,
        "risk_policy": dict, "recipient": str, "route_grants": list,
        "data_grants": list, "release": str, "deadline": str,
    },
    "Epoch": {"task": str, "limit": str, "exposure": dict, "generation": int},
    "Lease": {"epoch": str, "workload": str, "incarnation": str,
              "generation": int, "deadline": str},
    "ActionIntent": {"epoch": str, "workload": str, "incarnation": str,
                     "generation": int, "operation_key": str, "fingerprint": str,
                     "destination": str, "policy": str, "reservation": str},
    "SnapshotManifest": {"base": str, "patch": str, "tree": str, "materials": list},
    "BuildRecord": {"base": str, "patch": str, "tree": str, "materials": list,
                    "recipe": dict, "toolchain": str, "build_platform": str,
                    "target_platform": str, "observation": dict, "products": list},
    "CheckReceipt": {"task": str, "claim": str, "plan": str, "contract": str,
                     "subject": str, "environment": str, "definition": str,
                     "invocation": str, "challenge": str, "observation": str,
                     "outcome": str, "authority": str, "witnessed_commit": str},
    "DeliveryManifest": {"packet": str, "packet_version": int, "task": str,
                         "recipient": str, "contract": str, "plan": str,
                         "target": str, "observed_at": str, "patch": str, "tree": str,
                         "build": str, "subject": str, "obligations": list,
                         "receipts": list, "quality": str, "limitations": list,
                         "validity": dict},
    "JournalEvent": {"sequence": str, "event_type": str, "entity": str,
                     "operation": str, "policy": str, "fence": str,
                     "version": int, "payloads": list},
}
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9]*\Z", re.ASCII)


def canonical_record(data):
    """Validate the v1 envelope and return its canonical bytes and digest."""
    record = parse_json(data)
    if type(record) is not dict or set(record) != {"type", "version", "body"}:
        raise ValueError("invalid record envelope")
    kind = record["type"]
    if type(kind) is not str or not _IDENTIFIER.fullmatch(kind) or kind not in _SCHEMAS:
        raise ValueError("unknown record type")
    if type(record["version"]) is not int or record["version"] != 1:
        raise ValueError("unknown record version")
    body = record["body"]
    schema = _SCHEMAS[kind]
    if type(body) is not dict or set(body) != set(schema):
        raise ValueError("invalid record fields")
    if any(type(body[field]) is not field_type for field, field_type in schema.items()):
        raise ValueError("invalid field type")
    if any(not value for value in body.values() if type(value) is str):
        raise ValueError("empty string field")
    for field in ("generation", "version", "packet_version", "length"):
        if field in body and body[field] < 0:
            raise ValueError("negative version, length or generation")
    for field in ("contract_version", "plan_version"):
        if field in body and body[field] < 1:
            raise ValueError("invalid contract or plan version")
    if "sequence" in body and not re.fullmatch(r"0|[1-9][0-9]*", body["sequence"], re.ASCII):
        raise ValueError("invalid sequence")
    for field in ("deadline", "observed_at"):
        if field in body:
            value = body[field]
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value, re.ASCII):
                raise ValueError("timestamp must be UTC")
            try:
                datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError as exc:
                raise ValueError("invalid timestamp") from exc
    encoded = canonical_json(record)
    # Prefix is fixed and terminated; the canonical envelope itself binds type/version.
    digest = hashlib.sha256(b"forgeproof.record\x00" + encoded).hexdigest()
    return encoded, digest
