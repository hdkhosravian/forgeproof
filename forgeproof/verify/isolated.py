"""Separated artifact guest, external independent driver, and verifier signer (T055: AT-X1, AT-X2)."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from typing import Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobStore


class VerificationIsolationError(PermissionError):
    """Subject substitution, tampering, or unauthorized guest-issued receipt detected."""


@dataclass(frozen=True)
class ExternalObservation:
    invocation_id: str
    challenge: str
    criterion: str
    subject_digest: str
    driver_digest: str
    outcome: str  # "PASS" | "FAIL" | "INFRASTRUCTURE_FAILURE"
    guest_self_report: str
    driver_reason: str


@dataclass(frozen=True)
class IsolatedVerificationReceipt:
    observation: ExternalObservation
    signer_id: str
    signature: bytes
    receipt_digest: str


class IsolatedVerifier:
    """Separates an untrusted guest callback, an external driver callback and the verifier signer.

    Honesty: `guest_runner_fn` is an in-process callback, not a VM; separation is structural (the guest result
    never reaches the verdict or the signed body). `driver_digest` identifies `driver_id`, not driver bytes.
    """

    def __init__(
        self,
        blob_store: BlobStore,
        *,
        signer_id: str,
        sign_fn: Callable[[bytes], bytes],
    ):
        if not signer_id or not callable(sign_fn):
            raise ValueError("invalid isolated verifier signer")
        self.blob_store = blob_store
        self.signer_id = signer_id
        self._sign_fn = sign_fn

    def verify_subject(
        self,
        *,
        criterion: str,
        expected_subject_digest: str,
        driver_id: str,
        driver_fn: Callable[[bytes, str], tuple[bool, str]],
        guest_runner_fn: Callable[[bytes], dict],
    ) -> IsolatedVerificationReceipt:
        """Launch verified sealed bytes in an isolated guest, then independently assert behavior via external driver.

        Guest stdout, fake passing reports, or guest-generated receipts are treated strictly as untrusted data
        and NEVER satisfy the external assertion.
        """
        subject_bytes = self.blob_store.read(expected_subject_digest)
        if hashlib.sha256(subject_bytes).hexdigest() != expected_subject_digest:
            raise VerificationIsolationError("subject digest mismatch before launch")

        invocation_id = uuid.uuid4().hex
        challenge = hashlib.sha256(
            f"forgeproof.challenge.v1\0{invocation_id}\0{criterion}\0{expected_subject_digest}".encode()
        ).hexdigest()
        driver_digest = hashlib.sha256(f"driver:{driver_id}".encode("utf-8")).hexdigest()

        # Run untrusted guest (which may emit fake green stdout or try to forge a receipt). Guest crashes and
        # malformed output are untrusted data, never a verdict; the external driver alone decides.
        try:
            guest_output = guest_runner_fn(subject_bytes)
            guest_self_report = str(guest_output.get("self_report", "")) if isinstance(guest_output, dict) else ""
        except Exception as exc:
            guest_self_report = f"guest runner error: {type(exc).__name__}"

        # Independent external driver runs OUTSIDE guest control against the exact sealed bytes + challenge.
        try:
            passed, driver_reason = driver_fn(subject_bytes, challenge)
            outcome = "PASS" if passed is True else "FAIL"
            driver_reason = str(driver_reason)
        except Exception as exc:
            outcome = "INFRASTRUCTURE_FAILURE"
            driver_reason = f"driver error: {exc}"

        obs = ExternalObservation(
            invocation_id=invocation_id,
            challenge=challenge,
            criterion=criterion,
            subject_digest=expected_subject_digest,
            driver_digest=driver_digest,
            outcome=outcome,
            guest_self_report=guest_self_report,
            driver_reason=driver_reason,
        )
        body = {
            "invocation_id": obs.invocation_id,
            "challenge": obs.challenge,
            "criterion": obs.criterion,
            "subject_digest": obs.subject_digest,
            "driver_digest": obs.driver_digest,
            "outcome": obs.outcome,
            "driver_reason": obs.driver_reason,
            "signer_id": self.signer_id,
        }
        raw = canonical_json(body)
        receipt_digest = hashlib.sha256(b"forgeproof.iso-receipt.v1\x00" + raw).hexdigest()
        signature = self._sign_fn(b"forgeproof.signature.v1\x00check_receipt\x00" + raw)
        return IsolatedVerificationReceipt(
            observation=obs,
            signer_id=self.signer_id,
            signature=signature,
            receipt_digest=receipt_digest,
        )

    def verify_with_sensitivity_control(
        self,
        *,
        criterion: str,
        expected_subject_digest: str,
        failing_baseline_digest: str,
        driver_id: str,
        driver_fn: Callable[[bytes, str], tuple[bool, str]],
        guest_runner_fn: Callable[[bytes], dict],
    ) -> tuple[IsolatedVerificationReceipt, IsolatedVerificationReceipt]:
        """Run a known-failing baseline sensitivity control before accepting a subject pass (spec §87, AT-F04)."""
        baseline_rcpt = self.verify_subject(
            criterion=f"{criterion}:sensitivity_control",
            expected_subject_digest=failing_baseline_digest,
            driver_id=driver_id,
            driver_fn=driver_fn,
            guest_runner_fn=guest_runner_fn,
        )
        if baseline_rcpt.observation.outcome != "FAIL":
            raise VerificationIsolationError(
                f"sensitivity control failed: driver '{driver_id}' returned '{baseline_rcpt.observation.outcome}' instead of FAIL on known-failing baseline"
            )
        subject_rcpt = self.verify_subject(
            criterion=criterion,
            expected_subject_digest=expected_subject_digest,
            driver_id=driver_id,
            driver_fn=driver_fn,
            guest_runner_fn=guest_runner_fn,
        )
        return subject_rcpt, baseline_rcpt


def verify_isolated_receipt(
    receipt: IsolatedVerificationReceipt,
    *,
    verify_fn: Callable[[bytes, bytes], None] | None = None,
) -> None:
    """Verify canonical receipt digest binding and optional cryptographic signature."""
    obs = receipt.observation
    body = {
        "invocation_id": obs.invocation_id,
        "challenge": obs.challenge,
        "criterion": obs.criterion,
        "subject_digest": obs.subject_digest,
        "driver_digest": obs.driver_digest,
        "outcome": obs.outcome,
        "driver_reason": obs.driver_reason,
        "signer_id": receipt.signer_id,
    }
    raw = canonical_json(body)
    expected_digest = hashlib.sha256(b"forgeproof.iso-receipt.v1\x00" + raw).hexdigest()
    if receipt.receipt_digest != expected_digest:
        raise VerificationIsolationError("isolated verification receipt digest mismatch")
    if not isinstance(receipt.signature, (bytes, bytearray)) or len(receipt.signature) == 0:
        raise VerificationIsolationError("isolated verification receipt missing signature")
    if verify_fn is not None:
        verify_fn(b"forgeproof.signature.v1\x00check_receipt\x00" + raw, bytes(receipt.signature))


class ReceiptDeduplicator:
    """Ensures duplicate replays of the same verification receipt count strictly once and rejects mutated replays (AT-F04)."""

    def __init__(self) -> None:
        self._seen: dict[str, IsolatedVerificationReceipt] = {}

    def record(self, receipt: IsolatedVerificationReceipt) -> bool:
        """Return True if this invocation receipt is new, False if it is an exact duplicate replay."""
        inv_id = receipt.observation.invocation_id
        existing = self._seen.get(inv_id)
        if existing is not None:
            if existing.receipt_digest != receipt.receipt_digest:
                raise ValueError(
                    f"conflicting receipt digest for duplicate invocation_id '{inv_id}'"
                )
            return False
        self._seen[inv_id] = receipt
        return True

    def unique_count(self, *, criterion: str | None = None, outcome: str | None = None) -> int:
        return sum(
            1
            for r in self._seen.values()
            if (criterion is None or r.observation.criterion == criterion)
            and (outcome is None or r.observation.outcome == outcome)
        )

