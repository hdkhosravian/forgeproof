"""Owner and reviewer qualification gate for the assisted Haiku lane (T060)."""
from __future__ import annotations

from dataclasses import dataclass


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


def evaluate_assisted_gate(inputs: AssistedGateInputs) -> AssistedGateDecision:
    """Hold whenever owner account, effective Haiku model, data view, or boundary qualification is missing."""
    reasons: list[str] = []
    if not inputs.owner_account_authorized:
        reasons.append("unauthorized_owner_account")
    if not inputs.owner_approved_data_view:
        reasons.append("unapproved_data_view")
    if (
        not inputs.observed_effective_model
        or inputs.required_model_family.lower() not in inputs.observed_effective_model.lower()
    ):
        reasons.append("unavailable_or_mismatched_effective_model")
    if not inputs.isolation_evidence_passed:
        reasons.append("unqualified_isolation_boundary")
    if not inputs.recovery_drill_passed:
        reasons.append("unqualified_recovery_drill")
    if not inputs.trust_custody_enrolled:
        reasons.append("unqualified_trust_custody")
    if not inputs.deployment_verified:
        reasons.append("unqualified_local_deployment")
    if not inputs.reviewer_approved:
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
    )
