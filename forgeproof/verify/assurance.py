"""A3 adverse-condition verification gate and A4 incumbent-controlled formal approval gate (T101, T102: AT-R03, AT-C01)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from forgeproof.authority.crypto import CryptoError, ed25519_verify
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.storage.blobs import BlobIntegrityError, BlobStore
from forgeproof.verify.isolated import (
    IsolatedVerificationReceipt,
    IsolatedVerifier,
    VerificationIsolationError,
    verify_isolated_receipt,
)

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


@dataclass(frozen=True)
class AdverseConditionScenario:
    scenario_id: str
    task_class: str
    criterion: str
    fault_description: str


@dataclass(frozen=True)
class A3GateDecision:
    status: str  # "PASSED" | "BLOCKED"
    task_class: str
    subject_digest: str
    required_criterion: str
    floor_override_ignored: bool
    reasons: tuple[str, ...]


def run_a3_adverse_condition_driver(
    *,
    verifier: IsolatedVerifier,
    scenario: AdverseConditionScenario,
    expected_subject_digest: str,
    guest_runner_fn: Callable[[bytes], dict],
    adverse_fault_driver_fn: Callable[[bytes, str], tuple[bool, str]],
) -> IsolatedVerificationReceipt:
    """Execute the independent external adverse-condition driver outside guest control (T101)."""
    return verifier.verify_subject(
        criterion=scenario.criterion,
        expected_subject_digest=expected_subject_digest,
        driver_id=f"a3-adverse:{scenario.task_class}:{scenario.scenario_id}",
        driver_fn=adverse_fault_driver_fn,
        guest_runner_fn=guest_runner_fn,
    )


def evaluate_a3_gate(
    *,
    task_class: str,
    subject_digest: str,
    required_durable_criterion: str,
    unit_tests_passed: bool,
    external_receipts: tuple[IsolatedVerificationReceipt, ...],
    authorized_verifier_ids: frozenset[str],
    candidate_floor_lower_request: str | None = None,
    verifier_keys: dict[str, bytes] | None = None,
) -> A3GateDecision:
    """Enforce A3 durable-effect external verification; ordinary unit tests and candidate floor drops are insufficient (AT-R03)."""
    reasons: list[str] = []
    floor_override_ignored = False
    if candidate_floor_lower_request is not None:
        # Candidate cannot lower assurance floor under any circumstances.
        floor_override_ignored = True
        reasons.append(f"candidate request to lower floor ('{candidate_floor_lower_request}') ignored")

    if not unit_tests_passed:
        reasons.append("baseline unit checks not passed")

    candidate_receipts = [
        r
        for r in external_receipts
        if r.observation.subject_digest == subject_digest
        and r.observation.criterion == required_durable_criterion
        and r.signer_id in authorized_verifier_ids
    ]
    matching_receipts: list[IsolatedVerificationReceipt] = []
    for r in candidate_receipts:
        # Fail closed: a receipt whose signature cannot be checked against a configured key is a forgeable claim.
        pub = (verifier_keys or {}).get(r.signer_id)
        if pub is None:
            reasons.append(f"no public key configured for verifier '{r.signer_id}'")
            continue
        verify_fn = lambda msg, sig, _p=pub: ed25519_verify(_p, sig, msg)
        try:
            verify_isolated_receipt(r, verify_fn=verify_fn)
        except (VerificationIsolationError, CryptoError, ValueError) as exc:
            reasons.append(f"invalid A3 receipt from '{r.signer_id}': {exc}")
            continue
        matching_receipts.append(r)

    if not matching_receipts:
        reasons.append(
            f"missing independent external A3 receipt for required durable-effect criterion '{required_durable_criterion}'"
        )
        return A3GateDecision(
            status="BLOCKED",
            task_class=task_class,
            subject_digest=subject_digest,
            required_criterion=required_durable_criterion,
            floor_override_ignored=floor_override_ignored,
            reasons=tuple(reasons),
        )

    failures = [r for r in matching_receipts if r.observation.outcome != "PASS"]
    if failures:
        for fail in failures:
            reasons.append(
                f"adverse-condition external driver reported {fail.observation.outcome}: {fail.observation.driver_reason}"
            )
        return A3GateDecision(
            status="BLOCKED",
            task_class=task_class,
            subject_digest=subject_digest,
            required_criterion=required_durable_criterion,
            floor_override_ignored=floor_override_ignored,
            reasons=tuple(reasons),
        )

    if not unit_tests_passed:
        return A3GateDecision(
            status="BLOCKED",
            task_class=task_class,
            subject_digest=subject_digest,
            required_criterion=required_durable_criterion,
            floor_override_ignored=floor_override_ignored,
            reasons=tuple(reasons),
        )

    return A3GateDecision(
        status="PASSED",
        task_class=task_class,
        subject_digest=subject_digest,
        required_criterion=required_durable_criterion,
        floor_override_ignored=floor_override_ignored,
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class FormalEvidenceArtifact:
    artifact_id: str
    kind: str  # e.g., "proof", "model_check", "invariant_certificate"
    subject_digest: str
    artifact_digest: str
    verifier_tool_digest: str
    outcome: str  # "PASS" | "FAIL"


@dataclass(frozen=True)
class A4GateDecision:
    status: str  # "APPROVED" | "HOLD"
    task_class: str
    subject_digest: str
    challenger_id: str
    reasons: tuple[str, ...]


def evaluate_a4_gate(
    *,
    trust_custodian: TrustCustodian,
    task_class: str,
    subject_digest: str,
    challenger_id: str,
    a3_decision: A3GateDecision,
    required_formal_kinds: frozenset[str],
    formal_artifacts: tuple[FormalEvidenceArtifact, ...],
    incumbent_verifier_receipt: WitnessedReceipt | None,
    expert_approval_receipt: WitnessedReceipt | None,
    incumbent_verifier_key_ids: frozenset[str],
    blob_store: BlobStore | None = None,
    formal_checker_receipts: tuple[WitnessedReceipt, ...] | None = None,
    require_verified_formal_artifacts: bool = False,
) -> A4GateDecision:
    """Enforce incumbent-controlled A4 approval, blob- & receipt-verified formal evidence, and independent expert sign-off (T102, AT-C01)."""
    reasons: list[str] = []

    if a3_decision.status != "PASSED" or a3_decision.subject_digest != subject_digest:
        reasons.append("prerequisite A3 gate not passed for exact subject")

    # 1. Verify incumbent-controlled verifier receipt (challenger cannot verify/approve itself).
    if incumbent_verifier_receipt is None:
        reasons.append("missing independently controlled incumbent verifier receipt")
    else:
        if incumbent_verifier_receipt.signer_key_id not in incumbent_verifier_key_ids:
            reasons.append(
                f"verifier key '{incumbent_verifier_receipt.signer_key_id}' is not in incumbent-controlled verifier set"
            )
        try:
            trust_custodian.verify_receipt(
                incumbent_verifier_receipt,
                expected_role="verifier",
                require_current_unrevoked=True,
                reject_self_approval_of=challenger_id,
            )
        except TrustCustodyError as exc:
            reasons.append(f"incumbent verifier custody check failed: {exc}")
        if incumbent_verifier_receipt.body.get("subject_digest") != subject_digest:
            reasons.append("incumbent verifier receipt bound to different subject")
        if incumbent_verifier_receipt.body.get("outcome") != "PASS":
            reasons.append("incumbent verifier receipt did not pass")

    # 2. Verify policy-required formal evidence (proof / model-check) bound to exact subject, blob, and checker receipt.
    verified_checker_bodies: list[dict] = []
    if formal_checker_receipts is not None:
        for rcpt in formal_checker_receipts:
            if rcpt.signer_key_id not in incumbent_verifier_key_ids:
                reasons.append(
                    f"formal checker receipt signer '{rcpt.signer_key_id}' not in incumbent verifier set"
                )
                continue
            try:
                trust_custodian.verify_receipt(
                    rcpt,
                    expected_role="verifier",
                    require_current_unrevoked=True,
                    reject_self_approval_of=challenger_id,
                )
            except TrustCustodyError as exc:
                reasons.append(f"formal checker receipt verification failed: {exc}")
                continue
            verified_checker_bodies.append(rcpt.body)

    passing_kinds: set[str] = set()
    for a in formal_artifacts:
        if a.subject_digest != subject_digest or a.outcome != "PASS":
            continue
        if not _HEX64.fullmatch(a.artifact_digest) or not _HEX64.fullmatch(a.verifier_tool_digest):
            reasons.append(f"formal artifact '{a.artifact_id}' has invalid digest format")
            continue
        # Challenger-supplied artifact claims never satisfy a required formal kind unverified.
        must_verify = require_verified_formal_artifacts or bool(required_formal_kinds)
        if must_verify or blob_store is not None:
            if blob_store is None:
                reasons.append(f"blob_store required to verify formal artifact '{a.artifact_id}'")
                continue
            try:
                blob_store.read(a.artifact_digest)
            except (FileNotFoundError, BlobIntegrityError, ValueError) as exc:
                reasons.append(f"formal artifact '{a.artifact_id}' blob missing or corrupt: {exc}")
                continue
        if must_verify or formal_checker_receipts is not None:
            matched_checker = any(
                body.get("subject_digest") == subject_digest
                and body.get("artifact_digest") == a.artifact_digest
                and body.get("verifier_tool_digest") == a.verifier_tool_digest
                and body.get("kind") == a.kind
                and body.get("outcome") == "PASS"
                for body in verified_checker_bodies
            )
            if not matched_checker:
                reasons.append(
                    f"formal artifact '{a.artifact_id}' lacks signed incumbent checker receipt bound to subject and tool"
                )
                continue
        passing_kinds.add(a.kind)

    missing_formal = sorted(required_formal_kinds - passing_kinds)
    if missing_formal:
        reasons.append(f"missing required formal evidence: {missing_formal}")

    # 3. Verify independent human/owner expert decision (challenger cannot self-approve).
    if expert_approval_receipt is None:
        reasons.append("missing independent expert approval decision")
    else:
        try:
            trust_custodian.verify_receipt(
                expert_approval_receipt,
                expected_role="owner",
                require_current_unrevoked=True,
                reject_self_approval_of=challenger_id,
            )
        except TrustCustodyError as exc:
            reasons.append(f"expert approval custody check failed: {exc}")
        if expert_approval_receipt.body.get("subject_digest") != subject_digest:
            reasons.append("expert approval bound to different subject")
        if expert_approval_receipt.body.get("decision") != "APPROVED":
            reasons.append("expert decision is not APPROVED")

    if reasons:
        return A4GateDecision(
            status="HOLD",
            task_class=task_class,
            subject_digest=subject_digest,
            challenger_id=challenger_id,
            reasons=tuple(reasons),
        )
    return A4GateDecision(
        status="APPROVED",
        task_class=task_class,
        subject_digest=subject_digest,
        challenger_id=challenger_id,
        reasons=(),
    )
