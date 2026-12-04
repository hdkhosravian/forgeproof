"""Independent counterexample reproduction and localized repair with full re-verification (T078: AT-F09, AT-F11)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable

from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.storage.blobs import BlobStore
from .ancestry import CandidateNode, SearchAncestryStore


@dataclass(frozen=True)
class RepairOutcome:
    original_candidate_id: str
    original_held: bool
    reproduced_contradiction: bool
    repaired_candidate: CandidateNode | None
    final_plan_verified: bool
    reason: str


def reproduce_and_repair(
    *,
    task: str,
    candidate_id: str,
    diagnostic_id: str,
    criterion: str,
    counterexample_bytes: bytes,
    ancestry: SearchAncestryStore,
    evidence: EvidenceLedger,
    blob_store: BlobStore,
    reproduce_fn: Callable[[str, bytes], bool],
    repair_fn: Callable[[CandidateNode, bytes], tuple[bytes, bytes]],
    verify_full_final_plan_fn: Callable[[str], bool],
    candidate_author_ids: frozenset[str],
    signer: str = "verifier-1",
    repaired_metrics: dict[str, float] | None = None,
) -> RepairOutcome:
    """Independently reproduce a counterexample, hold/invalidate the green subject, and verify repaired subject.

    ``signer`` is the reproducer identity; it must not be one of ``candidate_author_ids`` (T078 independence).
    """
    if not signer or signer in candidate_author_ids:
        raise PermissionError(f"reproducer '{signer}' is not independent of the candidate authors")
    orig = ancestry.get_candidate(candidate_id)
    if orig is None or orig.task != task:
        raise LookupError(f"unknown candidate '{candidate_id}'")

    ev_blob = blob_store.seal(blob_store.stage(counterexample_bytes))
    evidence.intake(
        task=task,
        diagnostic_id=diagnostic_id,
        subject=orig.subject_digest,
        criterion=criterion,
        kind="contradiction",
        payload_digest=ev_blob,
        signer=signer,
        operation_key=f"intake:{task}:{diagnostic_id}",
    )

    reproduced = bool(reproduce_fn(orig.subject_digest, counterexample_bytes))
    if not reproduced:
        evidence.triage(
            task=task,
            diagnostic_id=diagnostic_id,
            disposition="CONTRADICTION_REJECTED",
            reason="independent reproduction did not confirm failure",
            operation_key=f"triage:{task}:{diagnostic_id}",
        )
        return RepairOutcome(candidate_id, False, False, None, False, "spurious_diagnostic_closed")

    # Confirmed contradiction immediately holds & invalidates the previously green subject (AT-F11).
    evidence.triage(
        task=task,
        diagnostic_id=diagnostic_id,
        disposition="CONTRADICTION_CONFIRMED",
        reason="independently reproduced counterexample",
        operation_key=f"triage:{task}:{diagnostic_id}",
    )
    ancestry.invalidate_incumbent(task, candidate_id)

    repaired_patch, repaired_subject = repair_fn(orig, counterexample_bytes)
    new_patch_digest = blob_store.seal(blob_store.stage(repaired_patch))
    new_subject_digest = blob_store.seal(blob_store.stage(repaired_subject))
    if new_subject_digest == orig.subject_digest:
        raise ValueError("repaired subject must produce a brand-new subject identity")

    full_plan_ok = bool(verify_full_final_plan_fn(new_subject_digest))
    repaired_id = f"{candidate_id}-repaired-{hashlib.sha256(new_subject_digest.encode()).hexdigest()[:8]}"
    repaired_node = CandidateNode(
        candidate_id=repaired_id,
        task=task,
        patch_digest=new_patch_digest,
        subject_digest=new_subject_digest,
        mechanism_family=orig.mechanism_family,
        parent_ids=(orig.candidate_id,),
        exposure_ids=orig.exposure_ids + (diagnostic_id,),
        eligible=full_plan_ok,
        mandatory_passed=full_plan_ok,
        # The repaired subject is new: never inherit the original's measurements as if they described it.
        metrics=dict(repaired_metrics or {}),
    )
    ancestry.record_candidate(repaired_node)
    if full_plan_ok:
        ancestry.promote_incumbent(task, repaired_id)
    return RepairOutcome(
        original_candidate_id=candidate_id,
        original_held=True,
        reproduced_contradiction=True,
        repaired_candidate=repaired_node,
        final_plan_verified=full_plan_ok,
        reason="repaired_and_verified" if full_plan_ok else "repaired_failed_final_plan",
    )
