"""Test helper: a T060 gate decision backed by a real journaled Ed25519 reviewer sign-off."""
from __future__ import annotations

import hashlib

from forgeproof.authority.assisted_gate import AssistedGateInputs, t060_signoff_metadata
from forgeproof.authority.crypto import ed25519_generate_keypair
from forgeproof.authority.signoffs import GateSignoffLedger, canonical_gate_body, sign_gate_body
from forgeproof.authority.trust import TrustCustodian


def signed_t060_gate(journal, projection, *, model: str = "claude-haiku-4-5", pilot_id: str = "p1", owner: str = "owner",
                     key_id: str = "t060-reviewer", flags: tuple[bool, ...] = (True,) * 5):
    """Enroll a reviewer key, record a signed T060 sign-off, and return (ledger, admitted decision)."""
    sk, pk = ed25519_generate_keypair()
    trust = TrustCustodian(journal, projection, require_authenticated_custodian=False)
    trust.enroll_key(custodian_id="root", key_id=key_id, role="custodian", public_key=pk, operation_key=f"enroll-{key_id}")
    ledger = GateSignoffLedger(journal, trust)
    digest = hashlib.sha256(f"evidence-{pilot_id}".encode()).hexdigest()
    inputs = AssistedGateInputs(flags[0], flags[1], model, "haiku", flags[2], flags[3], flags[4], True, False)
    meta = t060_signoff_metadata(inputs, digest)
    body = canonical_gate_body(gate_id="T060_ASSISTED_PILOT", subject_id=pilot_id, artifact_digest=digest,
                               author_or_challenger_id=owner, decision="APPROVED", metadata=meta)
    ledger.record_signoff(gate_id="T060_ASSISTED_PILOT", subject_id=pilot_id, artifact_digest=digest, signer_key_id=key_id,
                          expected_role="custodian", author_or_challenger_id=owner, decision="APPROVED",
                          signature=sign_gate_body(sk, body), metadata=meta, operation_key=f"so-{pilot_id}")
    gate = ledger.evaluate_t060_with_cryptographic_signoff(
        pilot_id=pilot_id, inputs_without_reviewer=inputs, evidence_digest=digest, author_id=owner)
    return ledger, gate
