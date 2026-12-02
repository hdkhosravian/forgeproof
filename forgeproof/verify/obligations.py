"""Compile approved fixture criteria against exact driver and subject identities."""
import hashlib
import re
from dataclasses import asdict, dataclass

from forgeproof.authority.policy import SignedDocument, verify_amendment, verify_fixture_plan, verify_policy
from forgeproof.build.fixture import FixtureEnvironment
from forgeproof.build.supervised import FixtureBuildObservation
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.storage.blobs import BlobStore

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


@dataclass(frozen=True)
class FixtureObligation:
    task: str
    contract: str
    plan: str
    plan_digest: str
    criterion: str
    definition_digest: str
    driver_digest: str
    subject_digest: str
    environment_digest: str
    assurance: str = "A2"
    repetitions: int = 1
    freshness: str = "fresh-invocation"


def _identifier(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def compile_fixture_plan(plan, *, expected_task, expected_repository, expected_contract, expected_plan, policy, delegation,
                         keys, owners, controllers, drivers, observation, store, approved_amendment=None):
    """Compile only owner-approved A2 fixture criteria against verifier-held drivers."""
    if not all(_identifier(value) for value in (expected_task, expected_repository, expected_contract, expected_plan)):
        raise ValueError("invalid expected plan identity")
    if (type(drivers) is not dict or type(observation) is not FixtureBuildObservation or
            type(observation.environment) is not FixtureEnvironment or not isinstance(store, BlobStore) or
            not isinstance(plan, SignedDocument) or type(plan.signature) is not bytes):
        raise ValueError("invalid trusted fixture inputs")
    drivers = dict(drivers)
    body = parse_json(canonical_json(plan.body))
    snapshot = SignedDocument(body, plan.signer, plan.signature)
    approved = verify_policy(policy, delegation, keys, owners)
    verify_fixture_plan(snapshot, keys, owners, controllers)
    if (type(body) is not dict or set(body) != {"task", "repository", "base", "contract", "plan", "criteria"} or
            body["task"] != expected_task or body["repository"] != expected_repository or
            body["repository"] != approved["repository"] or body["base"] != observation.base or
            body["contract"] != expected_contract or body["plan"] != expected_plan or
            type(body["criteria"]) is not list or not body["criteria"]):
        raise ValueError("plan identity mismatch")
    if (type(observation.sealed_blob) is not str or not _SHA.fullmatch(observation.sealed_blob) or
            observation.artifact_sha256 != observation.sealed_blob or observation.source_sha256 != observation.sealed_blob or
            observation.artifact_path != "next_integer.py" or observation.artifact_mode != "100644"):
        raise ValueError("invalid fixture subject")
    data = store.read(observation.sealed_blob)
    if len(data) != observation.artifact_length or hashlib.sha256(data).hexdigest() != observation.artifact_sha256:
        raise ValueError("sealed subject mismatch")
    environment_digest = hashlib.sha256(canonical_json(asdict(observation.environment))).hexdigest()
    if environment_digest != observation.environment_digest:
        raise ValueError("fixture environment mismatch")
    criteria = body["criteria"]
    seen = set()
    for criterion in criteria:
        if (type(criterion) is not dict or set(criterion) != {"id", "description", "driver", "driver_sha256", "assurance", "repetitions", "freshness"} or
                not _identifier(criterion["id"]) or not _identifier(criterion["driver"]) or
                type(criterion["description"]) is not str or not criterion["description"] or
                len(criterion["description"]) > 1000 or criterion["assurance"] != "A2" or
                type(criterion["repetitions"]) is not int or not 1 <= criterion["repetitions"] <= 100 or
                criterion["freshness"] != "fresh-invocation" or
                type(criterion["driver_sha256"]) is not str or not _SHA.fullmatch(criterion["driver_sha256"])):
            raise ValueError("invalid criterion definition")
        if criterion["id"] in seen:
            raise ValueError("duplicate criterion")
        seen.add(criterion["id"])
        driver = drivers.get(criterion["driver"])
        if type(driver) is not bytes or not driver or hashlib.sha256(driver).hexdigest() != criterion["driver_sha256"]:
            raise ValueError("unapproved or changed driver")
    approved_criteria = approved["criteria"]
    if approved_amendment is not None:
        if not isinstance(approved_amendment, SignedDocument) or type(approved_amendment.signature) is not bytes:
            raise ValueError("invalid approved amendment")
        amendment = SignedDocument(parse_json(canonical_json(approved_amendment.body)), approved_amendment.signer, approved_amendment.signature)
        verify_amendment(amendment, keys, owners, controllers)
        change = amendment.body
        if (type(change) is not dict or set(change) != {"task", "expected_version", "expected_contract_version", "changes"} or
                change["task"] != expected_task or type(change["expected_version"]) is not int or
                change["expected_version"] < 0 or type(change["expected_contract_version"]) is not int or
                change["expected_contract_version"] < 1 or
                expected_contract != f"contract-{change['expected_contract_version'] + 1}" or
                type(change["changes"]) is not dict or set(change["changes"]) != {"criteria"} or
                type(change["changes"]["criteria"]) is not list or
                any(not _identifier(value) for value in change["changes"]["criteria"]) or
                not set(approved_criteria).issubset(change["changes"]["criteria"])):
            raise ValueError("invalid approved criteria amendment")
        approved_criteria = change["changes"]["criteria"]
    if len(set(approved_criteria)) != len(approved_criteria) or seen != set(approved_criteria):
        raise ValueError("plan criteria do not match approved policy")
    plan_digest = hashlib.sha256(b"forgeproof.fixture-plan.v1\0" + canonical_json(body)).hexdigest()
    return tuple(FixtureObligation(expected_task, expected_contract, expected_plan, plan_digest, criterion["id"],
                                   hashlib.sha256(b"forgeproof.criterion.v1\0" + canonical_json(criterion)).hexdigest(),
                                   criterion["driver_sha256"], observation.sealed_blob, environment_digest,
                                   repetitions=criterion["repetitions"], freshness=criterion["freshness"])
                 for criterion in sorted(criteria, key=lambda value: value["id"]))


@dataclass(frozen=True)
class FixtureClaim:
    """An unsigned structural test input, never an authorized verification receipt."""
    task: str
    contract: str
    plan: str
    plan_digest: str
    criterion: str
    definition_digest: str
    driver_digest: str
    subject_digest: str
    environment_digest: str
    assurance: str
    freshness: str
    outcome: str
    invocation: str


def open_fixture_criteria(obligations, claims):
    """Simulate structural coverage; this does not authenticate or accept receipts."""
    obligations = tuple(obligations)
    if any(type(item) is not FixtureObligation or type(item.repetitions) is not int or not 1 <= item.repetitions <= 100 or
           item.assurance != "A2" or item.freshness != "fresh-invocation" or not all(_identifier(value) for value in (item.task, item.contract, item.plan, item.criterion)) or
           any(type(value) is not str or not _SHA.fullmatch(value) for value in
               (item.plan_digest, item.definition_digest, item.driver_digest, item.subject_digest, item.environment_digest))
           for item in obligations):
        raise ValueError("invalid fixture obligations")
    if len({item.criterion for item in obligations}) != len(obligations):
        raise ValueError("duplicate fixture obligation")
    unique = {}
    conflicts = set()
    for claim in claims:
        if (type(claim) is not FixtureClaim or not _identifier(claim.invocation) or
                type(claim.assurance) is not str or type(claim.freshness) is not str or type(claim.outcome) is not str):
            continue
        if claim.invocation in conflicts:
            continue
        previous = unique.get(claim.invocation)
        if previous is not None and previous != claim:
            conflicts.add(claim.invocation)
            del unique[claim.invocation]
        else:
            unique[claim.invocation] = claim
    levels = {"A0": 0, "A1": 1, "A2": 2, "A3": 3, "A4": 4}
    open_ids = []
    for obligation in obligations:
        accepted = 0
        for claim in unique.values():
            if (claim.outcome == "PASS" and claim.freshness == obligation.freshness and
                    levels.get(claim.assurance, -1) >= levels.get(obligation.assurance, 99) and
                    (claim.task, claim.contract, claim.plan, claim.plan_digest, claim.criterion,
                     claim.definition_digest, claim.driver_digest, claim.subject_digest, claim.environment_digest) ==
                    (obligation.task, obligation.contract, obligation.plan, obligation.plan_digest, obligation.criterion,
                     obligation.definition_digest, obligation.driver_digest, obligation.subject_digest, obligation.environment_digest)):
                accepted += 1
        if accepted < obligation.repetitions:
            open_ids.append(obligation.criterion)
    return tuple(sorted(open_ids))
