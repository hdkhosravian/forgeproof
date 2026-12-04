"""Conservative source-view and derived-output data scope propagation (T057: AT-F03, AT-F15, AT-N05)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)

_CLASSIFICATION_RANK = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


class DataScopeViolationError(PermissionError):
    """Derived output, continuation, cache entry, or route violates source-view restrictions."""


@dataclass(frozen=True)
class DataLabel:
    classification: str
    compartments: frozenset[str]
    source_ids: frozenset[str]
    obligations: frozenset[str]
    permitted_readers: frozenset[str]
    permitted_purposes: frozenset[str]
    permitted_destinations: frozenset[str]

    def __post_init__(self) -> None:
        if self.classification not in _CLASSIFICATION_RANK:
            raise ValueError(f"unknown classification: {self.classification}")


@dataclass(frozen=True)
class DeclassificationDecision:
    decision_id: str
    exact_output_digest: str
    destination: str
    reviewer_id: str
    approved_label: DataLabel

    def __post_init__(self) -> None:
        # A reviewed decision names a reviewer, an exact output digest and one destination.
        if (
            any(type(v) is not str or not v for v in (self.decision_id, self.destination, self.reviewer_id))
            or type(self.exact_output_digest) is not str
            or not _HEX64.fullmatch(self.exact_output_digest)
        ):
            raise ValueError("declassification requires decision, reviewer, destination and a sha256 output digest")


def derive_label(inputs: list[DataLabel] | tuple[DataLabel, ...]) -> DataLabel:
    """Compute conservative upper bound across all authorized inputs (spec §Runner, data and build boundaries).

    Strictest classification, union of compartments/sources/obligations,
    and intersection of permitted readers/purposes/destinations.
    """
    if not inputs:
        raise DataScopeViolationError("cannot conservatively bound empty or unknown source closure")
    strictest = max(inputs, key=lambda lbl: _CLASSIFICATION_RANK[lbl.classification]).classification
    compartments = frozenset().union(*(lbl.compartments for lbl in inputs))
    sources = frozenset().union(*(lbl.source_ids for lbl in inputs))
    obligations = frozenset().union(*(lbl.obligations for lbl in inputs))
    readers = set(inputs[0].permitted_readers)
    purposes = set(inputs[0].permitted_purposes)
    destinations = set(inputs[0].permitted_destinations)
    for lbl in inputs[1:]:
        readers.intersection_update(lbl.permitted_readers)
        purposes.intersection_update(lbl.permitted_purposes)
        destinations.intersection_update(lbl.permitted_destinations)
    return DataLabel(
        classification=strictest,
        compartments=compartments,
        source_ids=sources,
        obligations=obligations,
        permitted_readers=frozenset(readers),
        permitted_purposes=frozenset(purposes),
        permitted_destinations=frozenset(destinations),
    )


def check_transfer(
    label: DataLabel,
    *,
    target_classification: str,
    target_compartments: frozenset[str],
    target_reader: str,
    target_purpose: str,
    target_destination: str,
    live_active_sources: frozenset[str],
    output_bytes: bytes | None = None,
    declassification: DeclassificationDecision | None = None,
) -> None:
    """Enforce conservative label dominance, live source ACLs, and optional exact-byte declassification."""
    if target_classification not in _CLASSIFICATION_RANK:
        raise ValueError("invalid target_classification")

    # Recheck live source ACLs at every use (even for cached reads or continuations).
    if not label.source_ids.issubset(live_active_sources):
        revoked = sorted(label.source_ids - live_active_sources)
        raise DataScopeViolationError(f"source ACL revoked for {revoked}")

    # Exact-byte reviewed declassification permits ONLY its exact output bytes and destination.
    if declassification is not None:
        if output_bytes is None:
            raise DataScopeViolationError("declassification requires exact output bytes")
        actual_digest = hashlib.sha256(output_bytes).hexdigest()
        if (
            actual_digest != declassification.exact_output_digest
            or target_destination != declassification.destination
        ):
            raise DataScopeViolationError("declassification does not match exact output or destination")
        label = declassification.approved_label

    if _CLASSIFICATION_RANK[target_classification] < _CLASSIFICATION_RANK[label.classification]:
        raise DataScopeViolationError(
            f"target classification '{target_classification}' is lower than '{label.classification}'"
        )
    if not label.compartments.issubset(target_compartments):
        missing = sorted(label.compartments - target_compartments)
        raise DataScopeViolationError(f"target lacks compartment(s) {missing}")
    if target_reader not in label.permitted_readers:
        raise DataScopeViolationError(f"reader '{target_reader}' not permitted")
    if target_purpose not in label.permitted_purposes:
        raise DataScopeViolationError(f"purpose '{target_purpose}' not permitted")
    if target_destination not in label.permitted_destinations:
        raise DataScopeViolationError(f"destination '{target_destination}' not permitted")


@dataclass(frozen=True)
class ScopedContinuation:
    continuation_id: str
    tenant: str
    task: str
    profile: str
    route: str
    release: str
    label: DataLabel
    opaque_token: str


def verify_continuation_reuse(
    continuation: ScopedContinuation,
    *,
    tenant: str,
    task: str,
    profile: str,
    route: str,
    release: str,
    target_compartments: frozenset[str],
    target_destination: str,
    target_reader: str,
    target_purpose: str,
    target_classification: str,
    live_active_sources: frozenset[str],
) -> None:
    """Prevent opaque continuations from crossing task, route, release, or narrower compartment scopes."""
    if (
        continuation.tenant != tenant
        or continuation.task != task
        or continuation.profile != profile
        or continuation.route != route
        or continuation.release != release
    ):
        raise DataScopeViolationError("continuation scope mismatch (tenant/task/profile/route/release)")
    check_transfer(
        continuation.label,
        target_classification=target_classification,
        target_compartments=target_compartments,
        target_reader=target_reader,
        target_purpose=target_purpose,
        target_destination=target_destination,
        live_active_sources=live_active_sources,
    )


@dataclass(frozen=True)
class ImportScope:
    """Owner-side scope an owner-imported patch must satisfy (T057: binds source view to owner import)."""

    label: DataLabel
    owner_id: str
    classification: str
    compartments: frozenset[str]
    live_active_sources: frozenset[str]


IMPORT_PURPOSE = "assisted_import"
IMPORT_DESTINATION = "owner_import"


def check_owner_import(scope: ImportScope) -> None:
    """Deny import when the patch's derived label forbids the owner, the import purpose or its destination."""
    check_transfer(
        scope.label,
        target_classification=scope.classification,
        target_compartments=scope.compartments,
        target_reader=scope.owner_id,
        target_purpose=IMPORT_PURPOSE,
        target_destination=IMPORT_DESTINATION,
        live_active_sources=scope.live_active_sources,
    )
