"""Fixture policy authentication; trust keys come from the caller's manifest."""
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from forgeproof.core.canonical import canonical_json, parse_json


@dataclass(frozen=True)
class SignedDocument:
    body: dict
    signer: str
    signature: bytes


def signing_bytes(purpose, body):
    if purpose not in ("delegation", "policy", "admission", "amendment", "continuation", "fixture_grant", "build_record", "verification_plan", "check_receipt", "diagnostic"):
        raise ValueError("unsupported signature purpose")
    return b"forgeproof.signature.v1\0" + purpose.encode("ascii") + b"\0" + canonical_json(body)


def _verify(document, purpose, keys, allowed):
    if (type(document.signer) is not str or not document.signer or document.signer not in allowed or
            document.signer not in keys or type(keys[document.signer]) is not bytes or
            len(keys[document.signer]) != 32):
        raise ValueError("unauthorized signer")
    if type(document.signature) is not bytes or len(document.signature) != 64:
        raise ValueError("invalid signature")
    try:
        Ed25519PublicKey.from_public_bytes(keys[document.signer]).verify(
            document.signature, signing_bytes(purpose, document.body)
        )
    except (InvalidSignature, TypeError) as exc:
        raise ValueError("invalid signature") from exc


def _check_scope(scope):
    if type(scope) is not list or not scope or any(type(p) is not str or not p for p in scope):
        raise ValueError("invalid scope")
    if len(set(scope)) != len(scope):
        raise ValueError("duplicate scope")


def verify_policy(policy, delegation, keys, owners):
    """Verify exact path grants; a delegated policy may only narrow its grant."""
    if not isinstance(policy, SignedDocument) or type(policy.signature) is not bytes:
        raise ValueError("invalid policy")
    body = policy.body
    if type(body) is not dict or set(body) != {"repository", "scope", "criteria"}:
        raise ValueError("invalid policy")
    if type(body["repository"]) is not str or not body["repository"]:
        raise ValueError("invalid repository")
    _check_scope(body["scope"])
    if (type(body["criteria"]) is not list or not body["criteria"] or
            any(type(x) is not str or not x for x in body["criteria"]) or
            len(set(body["criteria"])) != len(body["criteria"])):
        raise ValueError("invalid criteria")
    if delegation is None:
        _verify(policy, "policy", keys, owners)
    else:
        if not isinstance(delegation, SignedDocument) or type(delegation.signature) is not bytes:
            raise ValueError("invalid delegation")
        grant = delegation.body
        if type(grant) is not dict or set(grant) != {"repository", "scope", "criteria", "delegate"}:
            raise ValueError("invalid delegation")
        _check_scope(grant["scope"])
        _verify(delegation, "delegation", keys, owners)
        if (type(grant["delegate"]) is not str or policy.signer != grant["delegate"] or
                body["repository"] != grant["repository"] or
                body["criteria"] != grant["criteria"] or
                not set(body["scope"]).issubset(grant["scope"])):
            raise ValueError("policy exceeds delegation")
        _verify(policy, "policy", keys, {grant["delegate"]})
    return parse_json(canonical_json(body))


def admit(policy, delegation, keys, owners, controllers, request, controller, sign, *, context=None):
    """Admit an exact request under a policy and verify the controller's signature.

    This is an offline fixture boundary, not a durable or live trust service.
    """
    import hashlib

    if (not isinstance(policy, SignedDocument) or type(controller) is not str or
            controller not in controllers or controller not in keys or not callable(sign)):
        raise ValueError("unauthorized controller")
    owner_keys = {keys[name] for name in owners if name in keys}
    controller_keys = {keys[name] for name in controllers if name in keys}
    if keys[controller] in owner_keys or (type(policy.signer) is str and policy.signer in keys and
                                          keys[policy.signer] in controller_keys):
        raise ValueError("controller key overlaps policy authority")
    approved = verify_policy(policy, delegation, keys, owners)
    if type(request) is not dict or set(request) != {"repository", "scope", "criteria"}:
        raise ValueError("invalid request")
    _check_scope(request["scope"])
    if (request["repository"] != approved["repository"] or
            request["criteria"] != approved["criteria"] or
            not set(request["scope"]).issubset(approved["scope"])):
        raise ValueError("request exceeds policy")
    body = {"policy_digest": hashlib.sha256(signing_bytes("policy", approved)).hexdigest(),
            "request": parse_json(canonical_json(request))}
    if context is not None:
        if type(context) is not dict:
            raise ValueError("invalid admission context")
        body["context"] = parse_json(canonical_json(context))
    document = SignedDocument(body, controller, sign(signing_bytes("admission", body)))
    _verify(document, "admission", keys, controllers)
    return document


def verify_amendment(document, keys, owners, controllers):
    """Verify an owner amendment with keys disjoint from controller authority."""
    if not isinstance(document, SignedDocument) or type(document.body) is not dict:
        raise ValueError("invalid amendment")
    if type(document.signer) is not str or document.signer not in keys or any(keys.get(name) == keys[document.signer] for name in controllers):
        raise ValueError("controller cannot authorize amendment")
    _verify(document, "amendment", keys, owners)


def verify_continuation(document, keys, owners, controllers):
    """Verify a finite continuation under owner keys, separated from controller keys."""
    if not isinstance(document, SignedDocument) or type(document.body) is not dict:
        raise ValueError("invalid continuation")
    if type(document.signer) is not str or document.signer not in keys or any(keys.get(name) == keys[document.signer] for name in controllers):
        raise ValueError("controller cannot authorize continuation")
    _verify(document, "continuation", keys, owners)


def verify_fixture_grant(document, keys, owners, controllers, policy, request):
    """Verify the synthetic repository base and source scope under an owner key."""
    import re

    if not isinstance(document, SignedDocument) or type(document.body) is not dict:
        raise ValueError("invalid fixture grant")
    if type(document.signer) is not str or document.signer not in keys or any(keys.get(name) == keys[document.signer] for name in controllers):
        raise ValueError("controller cannot authorize fixture grant")
    body = document.body
    if (set(body) != {"repository", "base", "ref", "target", "read_scope", "write_scope"} or
            type(body["repository"]) is not str or body["repository"] != request["repository"] or
            body["repository"] != policy["repository"] or type(body["base"]) is not str or
            not re.fullmatch(r"[0-9a-f]{40}", body["base"], re.ASCII) or
            type(body["ref"]) is not str or not body["ref"] or
            type(body["target"]) is not str or not body["target"]):
        raise ValueError("invalid fixture grant fields")
    _check_scope(body["read_scope"])
    _check_scope(body["write_scope"])
    _check_scope(request["scope"])
    if (not set(body["write_scope"]).issubset(policy["scope"]) or
            not set(request["scope"]).issubset(body["write_scope"]) or
            not set(body["write_scope"]).issubset(body["read_scope"])):
        raise ValueError("fixture scope exceeds grant")
    _verify(document, "fixture_grant", keys, owners)
    return parse_json(canonical_json(body))


def verify_admission(document, keys, owners, controllers):
    """Verify controller admission using independently configured role keys."""
    if (not isinstance(document, SignedDocument) or type(document.body) is not dict or
            type(document.signer) is not str or document.signer not in keys):
        raise ValueError("invalid admission")
    if any(keys.get(name) == keys[document.signer] for name in owners):
        raise ValueError("admission key overlaps owner authority")
    _verify(document, "admission", keys, controllers)


def verify_fixture_plan(document, keys, owners, controllers):
    """Verify fixture plan approval with an owner key distinct from controller keys."""
    if not isinstance(document, SignedDocument) or type(document.body) is not dict:
        raise ValueError("invalid verification plan")
    if type(document.signer) is not str or document.signer not in keys or any(keys.get(name) == keys[document.signer] for name in controllers):
        raise ValueError("controller cannot approve verification plan")
    _verify(document, "verification_plan", keys, owners)
