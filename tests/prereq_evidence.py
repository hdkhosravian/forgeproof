"""Test helper: complete passing T106 prerequisite evidence (T093, T096, T097, T104, T105) for one release."""
import hashlib

from forgeproof.ops.release_matrix import REQUIRED_PREREQUISITE_KINDS, PrerequisiteEvidence


def prereqs(release_id: str) -> tuple[PrerequisiteEvidence, ...]:
    return tuple(
        PrerequisiteEvidence(t, k, release_id, hashlib.sha256(f"{release_id}:{t}".encode()).hexdigest())
        for t, k in REQUIRED_PREREQUISITE_KINDS.items()
    )
