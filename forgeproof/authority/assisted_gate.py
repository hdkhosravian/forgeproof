"""Owner and reviewer qualification gate for the assisted Haiku lane (T060)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json


@dataclass(frozen=True)
class AssistedGateInputs:
    owner_account_authorized: bool
    owner_approved_data_view: bool
    observed_effective_model: str
    required_model_family: str
    isolation_evidence_passed: bool
    recovery_drill_passed: bool
    trust_custody_enrolled: bool
    deployment_verified: bool
    reviewer_approved: bool


@dataclass(frozen=True)
class AssistedGateDecision:
    status: str  # "ADMITTED_ASSISTED" | "HOLD"
    blocking_reasons: tuple[str, ...]
    human_signoff_pending: bool
    observed_model: str = ""  # model the owner observed when admitted; imports must match it
    # Handles to the journaled reviewer sign-off that admitted this decision. The decision itself is only a claim:
    # importers must call GateSignoffLedger.verify_t060_decision, which re-derives it from the signed inputs.
    pilot_id: str = ""
    evidence_digest: str = ""
    author_id: str = ""
    inputs_digest: str = ""


_INPUT_FIELDS = (
    "owner_account_authorized",
    "owner_approved_data_view",
    "observed_effective_model",
    "required_model_family",
    "isolation_evidence_passed",
    "recovery_drill_passed",
    "trust_custody_enrolled",
    "deployment_verified",
)


def gate_inputs_dict(inputs: AssistedGateInputs) -> dict:
    """Every gate input except the reviewer flag (that flag is proven by the signature itself)."""
    return {name: getattr(inputs, name) for name in _INPUT_FIELDS}


def gate_inputs_digest(inputs_dict: dict, evidence_digest: str) -> str:
    return hashlib.sha256(
        b"forgeproof.t060-gate-inputs.v1\x00" + canonical_json({"inputs": inputs_dict, "evidence_digest": evidence_digest})
    ).hexdigest()


def t060_signoff_metadata(inputs: AssistedGateInputs, evidence_digest: str) -> dict:
    """Metadata the reviewer must sign so the sign-off binds the evidence digest to the exact gate inputs."""
    d = gate_inputs_dict(inputs)
    return {
        "observed_model": inputs.observed_effective_model,
        "gate_inputs": d,
        "gate_inputs_digest": gate_inputs_digest(d, evidence_digest),
    }


def evaluate_assisted_gate(inputs: AssistedGateInputs) -> AssistedGateDecision:
    """Hold whenever owner account, effective Haiku model, data view, or boundary qualification is missing."""
    reasons: list[str] = []
    # Only literal True admits; truthy strings or ints from a loose caller never count as approval.
    if inputs.owner_account_authorized is not True:
        reasons.append("unauthorized_owner_account")
    if inputs.owner_approved_data_view is not True:
        reasons.append("unapproved_data_view")
    if (
        type(inputs.observed_effective_model) is not str
        or type(inputs.required_model_family) is not str
        or not inputs.required_model_family
        or not inputs.observed_effective_model
        or inputs.required_model_family.lower() not in inputs.observed_effective_model.lower()
    ):
        reasons.append("unavailable_or_mismatched_effective_model")
    if inputs.isolation_evidence_passed is not True:
        reasons.append("unqualified_isolation_boundary")
    if inputs.recovery_drill_passed is not True:
        reasons.append("unqualified_recovery_drill")
    if inputs.trust_custody_enrolled is not True:
        reasons.append("unqualified_trust_custody")
    if inputs.deployment_verified is not True:
        reasons.append("unqualified_local_deployment")
    if inputs.reviewer_approved is not True:
        reasons.append("pending_independent_reviewer_approval")

    if reasons:
        return AssistedGateDecision(
            status="HOLD",
            blocking_reasons=tuple(reasons),
            human_signoff_pending="pending_independent_reviewer_approval" in reasons,
        )
    return AssistedGateDecision(
        status="ADMITTED_ASSISTED",
        blocking_reasons=(),
        human_signoff_pending=False,
        observed_model=inputs.observed_effective_model,
    )
