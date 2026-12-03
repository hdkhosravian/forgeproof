"""Evaluation custodian split manifest isolating families, chronology, duplicates, and derivations (T088: AT-L3, AT-R09)."""
from __future__ import annotations

from dataclasses import dataclass

SPLIT_NAMES = frozenset({"dev", "restricted_promotion", "sealed_final"})


class SplitLeakageError(PermissionError):
    """Family, duplicate, derivation, or chronology overlap detected across custody splits."""


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    family_id: str
    content_fingerprint: str
    derived_from_id: str | None
    timestamp_s: int
    split: str


class CustodySplitManifest:
    """Enforces zero leakage between sealed_final cases and optimizer-visible dev/example/index/trace views."""

    def __init__(self, cases: list[BenchmarkCase]):
        for c in cases:
            if c.split not in SPLIT_NAMES:
                raise ValueError(f"invalid split '{c.split}'")
        self._cases = {c.case_id: c for c in cases}
        self._validate_disjointness()

    def _validate_disjointness(self) -> None:
        sealed = [c for c in self._cases.values() if c.split == "sealed_final"]
        non_sealed = [c for c in self._cases.values() if c.split != "sealed_final"]

        sealed_families = {c.family_id for c in sealed}
        sealed_fps = {c.content_fingerprint for c in sealed}
        sealed_ids = {c.case_id for c in sealed}

        min_sealed_ts = min((c.timestamp_s for c in sealed), default=None)

        for c in non_sealed:
            if c.family_id in sealed_families:
                raise SplitLeakageError(
                    f"family '{c.family_id}' leaks between {c.split} ('{c.case_id}') and sealed_final"
                )
            if c.content_fingerprint in sealed_fps:
                raise SplitLeakageError(
                    f"duplicate content fingerprint leaks between {c.split} ('{c.case_id}') and sealed_final"
                )
            if c.derived_from_id in sealed_ids:
                raise SplitLeakageError(
                    f"derivation '{c.case_id}' descends from sealed case '{c.derived_from_id}'"
                )
            if min_sealed_ts is not None and c.split == "dev" and c.timestamp_s > min_sealed_ts:
                raise SplitLeakageError(
                    f"chronology violation: dev case '{c.case_id}' post-dates sealed_final"
                )

        # Also check sealed cases aren't derived from dev cases.
        non_sealed_ids = {c.case_id for c in non_sealed}
        for c in sealed:
            if c.derived_from_id in non_sealed_ids:
                raise SplitLeakageError(
                    f"sealed case '{c.case_id}' derived from non-sealed '{c.derived_from_id}'"
                )

    def optimizer_visible_cases(self) -> tuple[BenchmarkCase, ...]:
        """Return ONLY dev cases; sealed_final and restricted_promotion stay strictly inaccessible."""
        return tuple(
            sorted((c for c in self._cases.values() if c.split == "dev"), key=lambda c: c.case_id)
        )

    def sealed_cases(self, *, custodian_authorized: bool) -> tuple[BenchmarkCase, ...]:
        if not custodian_authorized:
            raise SplitLeakageError("optimizer or unauthenticated caller denied access to sealed_final")
        return tuple(
            sorted(
                (c for c in self._cases.values() if c.split == "sealed_final"),
                key=lambda c: c.case_id,
            )
        )
