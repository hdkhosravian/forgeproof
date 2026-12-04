"""Ed25519-signed human/owner gate sign-off ledger covering T040, T060, T102, T106, and T107."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

from forgeproof.authority.assisted_gate import (
    AssistedGateDecision,
    AssistedGateInputs,
    evaluate_assisted_gate,
    gate_inputs_dict,
    gate_inputs_digest,
)
from forgeproof.authority.crypto import ed25519_sign
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.conditional_merge import DestinationAuthorityGrant
from forgeproof.ops.release_matrix import ReleaseCompatibilityMatrix, ReleaseReadinessReport

SIGNOFF_GATES = frozenset(
    {
        "T040_ADR_REVIEW",
        "T060_ASSISTED_PILOT",
        "T102_A4_EXPERT",
        "T106_RELEASE_MATRIX",
        "T107_DESTINATION_MERGE_GRANT",
    }
)

SIGNOFF_GATE_ROLES: dict[str, frozenset[str]] = {
    "T040_ADR_REVIEW": frozenset({"owner", "custodian"}),
    "T060_ASSISTED_PILOT": frozenset({"custodian"}),
    "T102_A4_EXPERT": frozenset({"owner"}),
    "T106_RELEASE_MATRIX": frozenset({"owner"}),
    "T107_DESTINATION_MERGE_GRANT": frozenset({"owner"}),
}


class GateSignoffError(PermissionError):
    """Gate sign-off is missing, tampered, self-approved, revoked, or bound to stale artifacts."""


@dataclass(frozen=True)
class SignedGateApproval:
    gate_id: str
    subject_id: str
    artifact_digest: str
    signer_key_id: str
    signer_role: str
    author_or_challenger_id: str
    decision: str  # "APPROVED" | "REJECTED"
    signature_hex: str
    journal_sequence: int
    payload: dict[str, Any]


def canonical_gate_body(
    *,
    gate_id: str,
    subject_id: str,
    artifact_digest: str,
    author_or_challenger_id: str,
    decision: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    if gate_id not in SIGNOFF_GATES:
        raise ValueError(f"unsupported signoff gate: {gate_id}")
    if decision not in ("APPROVED", "REJECTED"):
        raise ValueError(f"invalid decision: {decision}")
    return {
        "gate_id": gate_id,
        "subject_id": subject_id,
        "artifact_digest": artifact_digest,
        "author_or_challenger_id": author_or_challenger_id,
        "decision": decision,
        "metadata": metadata,
    }


def sign_gate_body(private_key: bytes, body: dict[str, Any]) -> bytes:
    """Create a real RFC 8032 Ed25519 signature over a canonical gate approval body."""
    message = b"forgeproof.receipt.v1\x00" + canonical_json(body)
    return ed25519_sign(private_key, message)


def digest_artifacts(artifacts: dict[str, bytes]) -> str:
    """Compute a deterministic domain-separated SHA-256 digest over named artifact bytes."""
    if not artifacts:
        raise ValueError("artifacts must be non-empty")
    ordered = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(artifacts.items())}
    return hashlib.sha256(b"forgeproof.gate-artifacts.v1\x00" + canonical_json(ordered)).hexdigest()


def compute_t106_matrix_digest(
    matrix: ReleaseCompatibilityMatrix,
    observed_at_results: dict[str | tuple[str, str, str, str, str], str],
    observed_metrics: dict[str, float],
) -> str:
    """Compute canonical digest binding full release matrix combinations, alarms, excluded modes, and evidence."""
    import math

    canonical_metrics: dict[str, str] = {}
    for k, v in sorted(observed_metrics.items()):
        if type(v) not in (int, float) or not math.isfinite(float(v)):
            raise ValueError(f"non-finite observed metric for '{k}'")
        canonical_metrics[k] = f"{float(v):.6f}"

    canonical_at: dict[str, str] = {}
    for raw_key, status in observed_at_results.items():
        if isinstance(raw_key, tuple) and len(raw_key) == 5:
            norm_key = f"{'/'.join(raw_key[:4])}:{raw_key[4]}"
        else:
            norm_key = str(raw_key)
        canonical_at[norm_key] = str(status)

    combos_payload = [
        {
            "role": c.role,
            "profile": c.profile,
            "host": c.host,
            "target": c.target,
            "enabled_modes": sorted(c.enabled_modes),
            "required_at_ids": list(c.required_at_ids),
            "rollback_ref": c.rollback_ref,
            "rollback_tested": c.rollback_tested,
            "owner_approved": c.owner_approved,
        }
        for _, c in sorted(matrix._combos.items())
    ]
    alarms_payload = [
        {
            "metric": a.metric,
            "max_threshold": f"{float(a.max_threshold):.6f}",
            "unit": a.unit,
            "severity": a.severity,
        }
        for a in matrix.alarms
    ]
    return hashlib.sha256(
        b"forgeproof.t106-matrix.v1\x00"
        + canonical_json(
            {
                "release_id": matrix.release_id,
                "combinations": combos_payload,
                "alarms": alarms_payload,
                "excluded_modes": sorted(matrix.excluded_modes),
                "prerequisite_evidence": sorted(
                    [
                        {"task_id": e.task_id, "kind": e.kind, "release_id": e.release_id, "digest": e.digest, "outcome": e.outcome}
                        for e in matrix.prerequisite_evidence
                    ],
                    key=lambda d: (d["task_id"], d["digest"]),
                ),
                "observed_at_results": dict(sorted(canonical_at.items())),
                "observed_metrics": canonical_metrics,
            }
        )
    ).hexdigest()


class GateSignoffLedger:
    """Journaled Ed25519 gate approval ledger enforcing independent authority and exact artifact binding."""

    def __init__(self, journal: AuthorityJournal, trust: TrustCustodian):
        self.journal = journal
        self.trust = trust

    def record_signoff(
        self,
        *,
        gate_id: str,
        subject_id: str,
        artifact_digest: str,
        signer_key_id: str,
        expected_role: str,
        author_or_challenger_id: str,
        decision: str,
        signature: bytes,
        metadata: dict[str, Any] | None = None,
        operation_key: str,
    ) -> SignedGateApproval:
        """Verify Ed25519 signature, role scope, and non-self-approval before journaling a gate sign-off."""
        if not subject_id or len(artifact_digest) != 64 or not author_or_challenger_id:
            raise ValueError("subject_id, 64-char artifact_digest, and author_or_challenger_id are required")
        allowed_roles = SIGNOFF_GATE_ROLES.get(gate_id)
        if allowed_roles is None:
            raise ValueError(f"unsupported signoff gate: {gate_id}")
        if expected_role not in allowed_roles:
            raise GateSignoffError(
                f"role '{expected_role}' is not authorized for gate '{gate_id}' (allowed: {sorted(allowed_roles)})"
            )
        body = canonical_gate_body(
            gate_id=gate_id,
            subject_id=subject_id,
            artifact_digest=artifact_digest,
            author_or_challenger_id=author_or_challenger_id,
            decision=decision,
            metadata=dict(metadata or {}),
        )
        receipt = WitnessedReceipt(
            receipt_id=f"{gate_id}:{subject_id}:{signer_key_id}",
            signer_key_id=signer_key_id,
            body=body,
            signature=signature,
            witnessed_seq=None,
        )
        try:
            key = self.trust.verify_receipt(
                receipt,
                expected_role=expected_role,
                require_current_unrevoked=True,
                reject_self_approval_of=author_or_challenger_id,
            )
        except TrustCustodyError as exc:
            raise GateSignoffError(f"gate sign-off rejected for {gate_id}: {exc}") from exc

        entry = self.journal.append(
            "GATE_SIGNOFF_RECORDED",
            f"{gate_id}:{subject_id}",
            operation_key,
            {
                "gate_id": gate_id,
                "subject_id": subject_id,
                "artifact_digest": artifact_digest,
                "signer_key_id": key.key_id,
                "signer_role": key.role,
                "author_or_challenger_id": author_or_challenger_id,
                "decision": decision,
                "signature_hex": signature.hex(),
                "body": body,
            },
        )
        return SignedGateApproval(
            gate_id=gate_id,
            subject_id=subject_id,
            artifact_digest=artifact_digest,
            signer_key_id=key.key_id,
            signer_role=key.role,
            author_or_challenger_id=author_or_challenger_id,
            decision=decision,
            signature_hex=signature.hex(),
            journal_sequence=entry.sequence,
            payload=body,
        )

    def verify_recorded_approval(
        self,
        *,
        gate_id: str,
        subject_id: str,
        expected_artifact_digest: str,
        expected_role: str,
        author_or_challenger_id: str,
    ) -> SignedGateApproval:
        """Re-verify the journaled Ed25519 sign-off against current trust custody and exact artifact digest."""
        allowed_roles = SIGNOFF_GATE_ROLES.get(gate_id)
        if allowed_roles is None or expected_role not in allowed_roles:
            raise GateSignoffError(f"role '{expected_role}' is not authorized for gate '{gate_id}'")
        self.journal.verify_continuity()
        entity = f"{gate_id}:{subject_id}"
        matched = [
            e
            for e in self.journal.read_entries()
            if e.event_type == "GATE_SIGNOFF_RECORDED" and e.entity == entity
        ]
        if not matched:
            raise GateSignoffError(f"no sign-off recorded for {entity}")
        latest = matched[-1]
        p = latest.body
        signed_body = p.get("body")
        if not isinstance(signed_body, dict):
            raise GateSignoffError(f"malformed signed body for {entity}")
        if (
            signed_body.get("gate_id") != gate_id
            or signed_body.get("subject_id") != subject_id
            or signed_body.get("artifact_digest") != expected_artifact_digest
            or p.get("artifact_digest") != expected_artifact_digest
        ):
            raise GateSignoffError(
                f"sign-off artifact digest drift for {entity}: signed={signed_body.get('artifact_digest')} current={expected_artifact_digest}"
            )
        if signed_body.get("decision") != "APPROVED" or p.get("decision") != "APPROVED":
            raise GateSignoffError(f"gate {entity} was not approved (decision={signed_body.get('decision')})")
        if signed_body.get("author_or_challenger_id") != author_or_challenger_id:
            raise GateSignoffError(f"sign-off author/challenger mismatch for {entity}")

        sig = bytes.fromhex(p["signature_hex"])
        receipt = WitnessedReceipt(
            receipt_id=f"{entity}:{p['signer_key_id']}",
            signer_key_id=p["signer_key_id"],
            body=signed_body,
            signature=sig,
            witnessed_seq=latest.sequence,
        )
        try:
            key = self.trust.verify_receipt(
                receipt,
                expected_role=expected_role,
                require_current_unrevoked=True,
                reject_self_approval_of=author_or_challenger_id,
            )
        except TrustCustodyError as exc:
            raise GateSignoffError(f"sign-off re-verification failed for {entity}: {exc}") from exc

        return SignedGateApproval(
            gate_id=signed_body["gate_id"],
            subject_id=signed_body["subject_id"],
            artifact_digest=signed_body["artifact_digest"],
            signer_key_id=key.key_id,
            signer_role=key.role,
            author_or_challenger_id=signed_body["author_or_challenger_id"],
            decision=signed_body["decision"],
            signature_hex=p["signature_hex"],
            journal_sequence=latest.sequence,
            payload=signed_body,
        )

    def evaluate_t060_with_cryptographic_signoff(
        self,
        *,
        pilot_id: str,
        inputs_without_reviewer: AssistedGateInputs,
        evidence_digest: str,
        author_id: str,
    ) -> AssistedGateDecision:
        """Bind T060 assisted gate directly to an independently verified Ed25519 reviewer sign-off."""
        try:
            approval = self.verify_recorded_approval(
                gate_id="T060_ASSISTED_PILOT",
                subject_id=pilot_id,
                expected_artifact_digest=evidence_digest,
                expected_role="custodian",
                author_or_challenger_id=author_id,
            )
            # The reviewer must have signed these exact inputs and this evidence digest; a sign-off without the
            # binding metadata (or over different inputs/model) never admits.
            meta = approval.payload.get("metadata") or {}
            current = gate_inputs_dict(inputs_without_reviewer)
            reviewer_ok = (
                meta.get("observed_model") == inputs_without_reviewer.observed_effective_model
                and meta.get("gate_inputs") == current
                and meta.get("gate_inputs_digest") == gate_inputs_digest(current, evidence_digest)
            )
        except GateSignoffError:
            reviewer_ok = False
        effective = AssistedGateInputs(
            owner_account_authorized=inputs_without_reviewer.owner_account_authorized,
            owner_approved_data_view=inputs_without_reviewer.owner_approved_data_view,
            observed_effective_model=inputs_without_reviewer.observed_effective_model,
            required_model_family=inputs_without_reviewer.required_model_family,
            isolation_evidence_passed=inputs_without_reviewer.isolation_evidence_passed,
            recovery_drill_passed=inputs_without_reviewer.recovery_drill_passed,
            trust_custody_enrolled=inputs_without_reviewer.trust_custody_enrolled,
            deployment_verified=inputs_without_reviewer.deployment_verified,
            reviewer_approved=reviewer_ok,
        )
        decision = evaluate_assisted_gate(effective)
        return replace(
            decision,
            pilot_id=pilot_id,
            evidence_digest=evidence_digest,
            author_id=author_id,
            inputs_digest=gate_inputs_digest(gate_inputs_dict(inputs_without_reviewer), evidence_digest),
        )

    def verify_t060_decision(self, decision: AssistedGateDecision) -> None:
        """Re-derive an admitted decision from the journaled Ed25519 sign-off; raise GateSignoffError otherwise.

        The decision object is unsigned and forgeable, so nothing in it is trusted except the handles used to find
        the sign-off. Admission is recomputed from the signed inputs and must match the decision's model and digest.
        """
        if decision.status != "ADMITTED_ASSISTED" or decision.blocking_reasons:
            raise GateSignoffError("assisted gate decision is not an admission")
        if not (decision.pilot_id and decision.evidence_digest and decision.author_id and decision.inputs_digest):
            raise GateSignoffError("assisted gate decision carries no sign-off binding (unsigned or forged)")
        approval = self.verify_recorded_approval(
            gate_id="T060_ASSISTED_PILOT",
            subject_id=decision.pilot_id,
            expected_artifact_digest=decision.evidence_digest,
            expected_role="custodian",
            author_or_challenger_id=decision.author_id,
        )
        meta = approval.payload.get("metadata") or {}
        signed = meta.get("gate_inputs")
        if (
            not isinstance(signed, dict)
            or meta.get("gate_inputs_digest") != decision.inputs_digest
            or gate_inputs_digest(signed, decision.evidence_digest) != decision.inputs_digest
        ):
            raise GateSignoffError("sign-off is not bound to the decision's gate inputs")
        try:
            rederived = evaluate_assisted_gate(AssistedGateInputs(**signed, reviewer_approved=True))
        except TypeError as exc:
            raise GateSignoffError("signed gate inputs are malformed") from exc
        if rederived.status != "ADMITTED_ASSISTED" or rederived.observed_model != decision.observed_model:
            raise GateSignoffError("signed gate inputs do not admit the claimed decision")

    def verify_t106_release_matrix_signoff(
        self,
        *,
        matrix: ReleaseCompatibilityMatrix,
        observed_at_results: dict[str, str],
        observed_metrics: dict[str, float],
        author_id: str,
    ) -> ReleaseReadinessReport:
        """Require a valid Ed25519 owner sign-off over exact matrix & AT evidence before declaring READY."""
        report = matrix.evaluate_readiness(
            observed_at_results=observed_at_results,
            observed_metrics=observed_metrics,
        )
        evidence_digest = compute_t106_matrix_digest(matrix, observed_at_results, observed_metrics)
        try:
            self.verify_recorded_approval(
                gate_id="T106_RELEASE_MATRIX",
                subject_id=matrix.release_id,
                expected_artifact_digest=evidence_digest,
                expected_role="owner",
                author_or_challenger_id=author_id,
            )
            return report
        except GateSignoffError as exc:
            return ReleaseReadinessReport(
                status="HOLD",
                release_id=report.release_id,
                verified_combinations=report.verified_combinations,
                excluded_denials_verified=report.excluded_denials_verified,
                pending_owner_reviews=report.pending_owner_reviews + (f"ed25519_owner_signoff:{exc}",),
                missing_evidence=report.missing_evidence,
                alarm_breaches=report.alarm_breaches,
            )

    def materialize_t107_destination_grant(
        self,
        *,
        grant_id: str,
        repo: str,
        target_ref: str,
        authorized_principal: str,
        requester_id: str,
    ) -> DestinationAuthorityGrant:
        """Materialize an enabled T107 DestinationAuthorityGrant ONLY if backed by a verified Ed25519 owner sign-off."""
        grant_digest = hashlib.sha256(
            b"forgeproof.t107-grant.v1\x00"
            + canonical_json(
                {
                    "grant_id": grant_id,
                    "repo": repo,
                    "target_ref": target_ref,
                    "authorized_principal": authorized_principal,
                }
            )
        ).hexdigest()
        self.verify_recorded_approval(
            gate_id="T107_DESTINATION_MERGE_GRANT",
            subject_id=grant_id,
            expected_artifact_digest=grant_digest,
            expected_role="owner",
            author_or_challenger_id=requester_id,
        )
        return DestinationAuthorityGrant(
            grant_id=grant_id,
            repo=repo,
            target_ref=target_ref,
            authorized_principal=authorized_principal,
            enabled=True,
            revoked=False,
        )
