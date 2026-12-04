"""Test support: authority-derived publication coverage (witnessed verifier receipts).

`JournaledMailbox.publish` no longer accepts caller-asserted coverage. Tests that only need a published
packet call `publish_covered`, which enrolls one verifier key and journals a witnessed PASS receipt for
every contract criterion of the subject, exactly as an independent verifier would.
"""
from __future__ import annotations

from forgeproof.authority.crypto import ed25519_public_key_from_private, ed25519_sign
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.core.canonical import canonical_json

SUPPORT_VERIFIER_SEED = bytes([42]) * 32
SUPPORT_VERIFIER_ID = "support-verifier"


def ensure_verifier(mailbox) -> TrustCustodian:
    """Attach a custodian to the mailbox (if it has none) and enroll the support verifier key once."""
    if mailbox.trust is None:
        mailbox.trust = TrustCustodian(mailbox.journal, mailbox.projection, require_authenticated_custodian=False)
    mailbox.trust.enroll_key(
        custodian_id="support-custodian", key_id=SUPPORT_VERIFIER_ID, role="verifier",
        public_key=ed25519_public_key_from_private(SUPPORT_VERIFIER_SEED), operation_key="support:enroll-verifier",
    )
    return mailbox.trust


def witnessed_receipt(trust: TrustCustodian, *, task: str, subject: str, criterion: str,
                      build_digest: str | None = None, outcome: str = "PASS", seed: bytes = SUPPORT_VERIFIER_SEED,
                      signer_key_id: str = SUPPORT_VERIFIER_ID, label: str = "") -> WitnessedReceipt:
    body = {"task": task, "subject": subject, "criterion": criterion, "outcome": outcome}
    if build_digest is not None:
        body["build_digest"] = build_digest
    receipt = WitnessedReceipt(
        f"support-{task}-{subject}-{criterion}{label}", signer_key_id, body,
        ed25519_sign(seed, b"forgeproof.receipt.v1\x00" + canonical_json(body)),
    )
    return trust.witness_receipt(receipt, operation_key=f"support-witness:{receipt.receipt_id}")


def publish_covered(mailbox, **kwargs):
    """`mailbox.publish(**kwargs)` backed by witnessed PASS receipts for the contract's criteria."""
    before = mailbox.projection.trust_revision()
    trust = ensure_verifier(mailbox)
    base = getattr(mailbox, "_support_trust_base", None)
    if base is None:
        base = mailbox._support_trust_base = before  # revision a test computed before the helper enrolled its verifier
    if kwargs.get("expected_trust_revision") in (before, base):  # enrolling the verifier is not drift the test meant to inject
        kwargs["expected_trust_revision"] = mailbox.projection.trust_revision()
    contract = mailbox.projection.get_contract(kwargs["task"])
    criteria = list(contract["criteria"]) if contract is not None and isinstance(contract["criteria"], list) else []
    if kwargs.get("receipts") is None:
        kwargs["receipts"] = tuple(
            witnessed_receipt(trust, task=kwargs["task"], subject=kwargs["subject"], criterion=c,
                              build_digest=kwargs.get("build_record_digest"))
            for c in criteria
        )
    return mailbox.publish(**kwargs)
