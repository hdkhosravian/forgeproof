"""Offline fixture receipts; no live witness or production trust is asserted."""
import hashlib
import re
from dataclasses import asdict, dataclass

from forgeproof.authority.crypto import CryptoError, ed25519_verify
from forgeproof.authority.policy import SignedDocument, signing_bytes
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.records import canonical_record
from .invoke import FixtureInvocation, FixtureVerifier
from .obligations import FixtureObligation, compile_fixture_plan, open_fixture_criteria

_UNWITNESSED = "UNWITNESSED_FIXTURE"


@dataclass(frozen=True)
class SignedFixtureReceipt:
    canonical: bytes
    digest: str
    signer: str
    signature: bytes
    observation: FixtureInvocation


@dataclass(frozen=True)
class FixtureIssueResult:
    obligation: FixtureObligation
    observation: FixtureInvocation
    receipt: SignedFixtureReceipt | None


def _verifier_key(signer, trusted_verifiers, revoked, excluded_keys):
    if (type(signer) is not str or not signer or type(trusted_verifiers) is not dict or
            signer not in trusted_verifiers or type(trusted_verifiers[signer]) is not bytes or
            len(trusted_verifiers[signer]) != 32 or not isinstance(revoked, (set, frozenset, list, tuple)) or
            any(type(name) is not str for name in revoked) or signer in revoked):
        raise ValueError("untrusted or revoked fixture verifier")
    if any(name in trusted_verifiers and trusted_verifiers[name] == trusted_verifiers[signer] for name in revoked):
        raise ValueError("fixture verifier key is revoked")
    if (not isinstance(excluded_keys, (tuple, list, set, frozenset)) or
            any(type(value) is not bytes or len(value) != 32 for value in excluded_keys) or
            trusted_verifiers[signer] in excluded_keys):
        raise ValueError("fixture verifier key is not independently scoped")
    return trusted_verifiers[signer]


def _receipt_body(observation, signer):
    return {"task": observation.task, "claim": observation.criterion, "plan": observation.plan,
            "contract": observation.contract, "subject": observation.subject_digest,
            "environment": observation.environment_digest, "definition": observation.definition_digest,
            "invocation": observation.invocation, "challenge": observation.challenge,
            "observation": observation.observation_digest, "outcome": observation.outcome,
            "authority": signer, "witnessed_commit": _UNWITNESSED}


def verify_fixture_receipt(receipt, obligation, *, trusted_verifiers, revoked, excluded_keys):
    """Check a fixture receipt and current signer scope; this does not establish a witness."""
    if type(receipt) is not SignedFixtureReceipt or type(obligation) is not FixtureObligation:
        raise ValueError("invalid fixture receipt")
    key = _verifier_key(receipt.signer, trusted_verifiers, revoked, excluded_keys)
    obs = receipt.observation
    _validate_observation(obs, obligation)
    canonical, digest = canonical_record(receipt.canonical)
    envelope = parse_json(canonical)
    if (canonical != receipt.canonical or digest != receipt.digest or envelope["type"] != "CheckReceipt" or
            envelope["body"] != _receipt_body(obs, receipt.signer) or
            type(receipt.signature) is not bytes or len(receipt.signature) != 64):
        raise ValueError("invalid fixture receipt identity")
    try:
        ed25519_verify(key, receipt.signature, signing_bytes("check_receipt", envelope))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid fixture verifier signature") from exc
    return obs


def _validate_observation(obs, obligation):
    open_fixture_criteria([obligation], [])
    if type(obs) is not FixtureInvocation:
        raise ValueError("invalid fixture observation")
    identity = asdict(obs)
    supplied_digest = identity.pop("observation_digest")
    expected_digest = hashlib.sha256(b"forgeproof.fixture-observation.v1\0" + canonical_json(identity)).hexdigest()
    if (supplied_digest != expected_digest or obs.kind != "SUBJECT" or obs.control_label is not None or
            obs.outcome not in ("PASS", "FAIL") or obs.reason != "assertion" or
            type(obs.invocation) is not str or not re.fullmatch(r"[0-9a-f]{32}", obs.invocation, re.ASCII) or
            type(obs.challenge) is not str or not re.fullmatch(r"[0-9a-f]{64}", obs.challenge, re.ASCII) or
            type(obs.driver_output_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", obs.driver_output_digest, re.ASCII) or
            (obs.task, obs.contract, obs.plan, obs.plan_digest, obs.criterion, obs.definition_digest,
             obs.driver_digest, obs.subject_digest, obs.environment_digest, obs.assurance, obs.freshness) !=
            (obligation.task, obligation.contract, obligation.plan, obligation.plan_digest, obligation.criterion,
             obligation.definition_digest, obligation.driver_digest, obligation.subject_digest,
             obligation.environment_digest, obligation.assurance, obligation.freshness)):
        raise ValueError("receipt observation does not match obligation")


class FixtureReceiptIssuer:
    """Trusted fixture boundary: compile and execute before asking the scoped signer."""

    def __init__(self, verifier, *, signer, sign, trusted_verifiers, revoked, excluded_keys,
                 policy, delegation, keys, owners, controllers, drivers,
                 task, repository, contract, plan, approved_amendment=None):
        if type(verifier) is not FixtureVerifier or not callable(sign):
            raise ValueError("invalid fixture issuer")
        self.verifier, self.signer, self.sign = verifier, signer, sign
        self.trusted_verifiers, self.revoked = dict(trusted_verifiers), revoked
        self.keys = dict(keys)
        self.owners, self.controllers, self.drivers = frozenset(owners), frozenset(controllers), dict(drivers)
        self.excluded_keys = tuple(excluded_keys) + tuple(self.keys[name] for name in self.owners | self.controllers if name in self.keys)
        def snapshot(document):
            if document is None:
                return None
            if not isinstance(document, SignedDocument) or type(document.signature) is not bytes:
                raise ValueError("invalid trusted policy")
            return SignedDocument(parse_json(canonical_json(document.body)), document.signer, document.signature)
        self.policy, self.delegation = snapshot(policy), snapshot(delegation)
        self.approved_amendment = snapshot(approved_amendment)
        self.task, self.repository, self.contract, self.plan = task, repository, contract, plan

    def issue(self, signed_plan, observation, criterion, *, timeout=10):
        key = _verifier_key(self.signer, self.trusted_verifiers, self.revoked, self.excluded_keys)
        if not isinstance(signed_plan, SignedDocument) or type(signed_plan.signature) is not bytes:
            raise ValueError("invalid signed plan")
        snapshot = SignedDocument(parse_json(canonical_json(signed_plan.body)), signed_plan.signer, signed_plan.signature)
        drivers = dict(self.drivers)
        obligations = compile_fixture_plan(snapshot, expected_task=self.task, expected_repository=self.repository,
                                           expected_contract=self.contract, expected_plan=self.plan,
                                           policy=self.policy, delegation=self.delegation, keys=self.keys,
                                           owners=self.owners, controllers=self.controllers, drivers=drivers,
                                           observation=observation, store=self.verifier.store,
                                           approved_amendment=self.approved_amendment)
        matches = [item for item in obligations if item.criterion == criterion]
        if len(matches) != 1:
            raise ValueError("criterion not approved")
        obligation = matches[0]
        driver_id = next(item["driver"] for item in snapshot.body["criteria"] if item["id"] == criterion)
        observed = self.verifier.invoke(obligation, drivers[driver_id], timeout=timeout)
        if observed.kind != "SUBJECT" or observed.outcome == "INFRASTRUCTURE_FAILURE":
            return FixtureIssueResult(obligation, observed, None)
        _validate_observation(observed, obligation)
        if _verifier_key(self.signer, self.trusted_verifiers, self.revoked, self.excluded_keys) != key:
            raise ValueError("verifier trust changed")
        envelope = {"type": "CheckReceipt", "version": 1, "body": _receipt_body(observed, self.signer)}
        canonical, digest = canonical_record(canonical_json(envelope))
        signature = self.sign(signing_bytes("check_receipt", envelope))
        if type(signature) is not bytes or len(signature) != 64:
            raise ValueError("invalid fixture verifier signature")
        try:
            ed25519_verify(key, signature, signing_bytes("check_receipt", envelope))
        except (CryptoError, TypeError, ValueError) as exc:
            raise ValueError("invalid fixture verifier signature") from exc
        receipt = SignedFixtureReceipt(canonical, digest, self.signer, signature, observed)
        verify_fixture_receipt(receipt, obligation, trusted_verifiers=self.trusted_verifiers,
                               revoked=self.revoked, excluded_keys=self.excluded_keys)
        return FixtureIssueResult(obligation, observed, receipt)


def accept_fixture_receipt(db, receipt, obligation, *, trusted_verifiers, revoked, excluded_keys):
    """Store one verified fixture invocation; exact replays create no additional receipt."""
    from forgeproof.storage.sqlite import StateConflict, _require_foreign_keys

    observed = verify_fixture_receipt(receipt, obligation, trusted_verifiers=trusted_verifiers,
                                      revoked=revoked, excluded_keys=excluded_keys)
    encoded_observation = canonical_json(asdict(observed))
    _require_foreign_keys(db)
    db.execute("BEGIN IMMEDIATE")
    try:
        verify_fixture_receipt(receipt, obligation, trusted_verifiers=trusted_verifiers,
                               revoked=revoked, excluded_keys=excluded_keys)
        row = db.execute("SELECT digest, canonical, signer, signature, observation FROM fixture_receipts WHERE invocation=?",
                         (observed.invocation,)).fetchone()
        values = (receipt.digest, receipt.canonical, receipt.signer, receipt.signature, encoded_observation)
        if row:
            if row != values:
                raise StateConflict("invocation reused with changed receipt")
            db.execute("COMMIT")
            return False
        conflict = db.execute("SELECT invocation FROM fixture_receipts WHERE challenge=? OR digest=?",
                              (observed.challenge, receipt.digest)).fetchone()
        if conflict:
            raise StateConflict("challenge or receipt identity already used")
        db.execute("INSERT INTO fixture_receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (observed.invocation, observed.challenge, observed.task, observed.criterion, receipt.digest,
                    receipt.canonical, receipt.signer, receipt.signature, encoded_observation))
        db.execute("COMMIT")
        return True
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def count_fixture_receipts(db, obligation, *, trusted_verifiers, revoked, excluded_keys):
    """Count currently trusted matching PASS invocations; any matching signed FAIL leaves none conclusive."""
    if type(obligation) is not FixtureObligation:
        raise ValueError("invalid fixture obligation")
    rows = db.execute("SELECT canonical, digest, signer, signature, observation FROM fixture_receipts WHERE task=? AND criterion=? ORDER BY invocation",
                      (obligation.task, obligation.criterion)).fetchall()
    count = failures = 0
    for canonical, digest, signer, signature, raw_observation in rows:
        _verifier_key(signer, trusted_verifiers, revoked, excluded_keys)
        try:
            observation = FixtureInvocation(**parse_json(raw_observation))
            receipt = SignedFixtureReceipt(canonical, digest, signer, signature, observation)
            observed = verify_fixture_receipt(receipt, obligation, trusted_verifiers=trusted_verifiers,
                                              revoked=revoked, excluded_keys=excluded_keys)
        except (ValueError, TypeError):
            continue
        if observed.outcome == "PASS":
            count += 1
        else:
            failures += 1
    # A valid signed failure of the same obligation makes earlier passes non-conclusive.
    return 0 if failures else count
