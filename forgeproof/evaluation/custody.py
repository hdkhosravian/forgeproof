"""Evaluation custodian split manifest isolating families, chronology, duplicates, and derivations (T088: AT-L3, AT-R09)."""
from __future__ import annotations

from dataclasses import dataclass

SPLIT_NAMES = frozenset({"dev", "restricted_promotion", "sealed_final"})
_SPLIT_CHRONOLOGY_ORDER = ("dev", "restricted_promotion", "sealed_final")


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
    """Enforces zero leakage across ALL custody splits (dev, restricted_promotion, sealed_final)."""

    def __init__(self, cases: list[BenchmarkCase]):
        self._cases: dict[str, BenchmarkCase] = {}
        for c in cases:
            if c.split not in SPLIT_NAMES:
                raise ValueError(f"invalid split '{c.split}'")
            if type(c.timestamp_s) is not int:
                raise ValueError(f"invalid timestamp_s for case '{c.case_id}'")
            if c.case_id in self._cases:
                raise SplitLeakageError(f"duplicate benchmark case_id '{c.case_id}'")
            self._cases[c.case_id] = c
        self._validate_disjointness()

    def _ancestors(self, case: BenchmarkCase) -> set[str]:
        ancestors: set[str] = set()
        cur = case.derived_from_id
        while cur is not None and cur not in ancestors:
            ancestors.add(cur)
            parent = self._cases.get(cur)
            cur = parent.derived_from_id if parent is not None else None
        return ancestors

    def _validate_disjointness(self) -> None:
        by_split: dict[str, list[BenchmarkCase]] = {s: [] for s in _SPLIT_CHRONOLOGY_ORDER}
        for c in self._cases.values():
            by_split[c.split].append(c)

        # Pairwise family, content fingerprint, and transitive derivation disjointness across ALL split pairs.
        split_order = _SPLIT_CHRONOLOGY_ORDER
        for i, earlier_split in enumerate(split_order):
            earlier_cases = by_split[earlier_split]
            if not earlier_cases:
                continue
            earlier_families = {c.family_id for c in earlier_cases}
            earlier_fps = {c.content_fingerprint for c in earlier_cases}
            earlier_ids = {c.case_id for c in earlier_cases}
            max_earlier_ts = max(c.timestamp_s for c in earlier_cases)

            for later_split in split_order[i + 1 :]:
                later_cases = by_split[later_split]
                if not later_cases:
                    continue
                later_families = {c.family_id for c in later_cases}
                later_fps = {c.content_fingerprint for c in later_cases}
                later_ids = {c.case_id for c in later_cases}
                min_later_ts = min(c.timestamp_s for c in later_cases)

                shared_families = earlier_families & later_families
                if shared_families:
                    raise SplitLeakageError(
                        f"family {sorted(shared_families)} leaks between {earlier_split} and {later_split}"
                    )
                shared_fps = earlier_fps & later_fps
                if shared_fps:
                    raise SplitLeakageError(
                        f"duplicate content fingerprint leaks between {earlier_split} and {later_split}"
                    )
                for c in earlier_cases:
                    leaked = self._ancestors(c) & later_ids
                    if leaked:
                        raise SplitLeakageError(
                            f"derivation '{c.case_id}' in {earlier_split} transitively descends from "
                            f"{later_split} case(s) {sorted(leaked)}"
                        )
                for c in later_cases:
                    leaked = self._ancestors(c) & earlier_ids
                    if leaked:
                        raise SplitLeakageError(
                            f"derivation '{c.case_id}' in {later_split} transitively descends from "
                            f"{earlier_split} case(s) {sorted(leaked)}"
                        )
                # Siblings: cases in different splits that share any ancestor (even one outside the manifest) are relatives.
                shared_ancestors = (
                    set().union(*(self._ancestors(c) for c in earlier_cases))
                    & set().union(*(self._ancestors(c) for c in later_cases))
                )
                if shared_ancestors:
                    raise SplitLeakageError(
                        f"derivation siblings share ancestor(s) {sorted(shared_ancestors)} across "
                        f"{earlier_split} and {later_split}"
                    )
                if max_earlier_ts > min_later_ts:
                    raise SplitLeakageError(
                        f"chronology violation: {earlier_split} case post-dates {later_split} "
                        f"({max_earlier_ts} > {min_later_ts})"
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

    def filter_optimizer_artifacts(self, artifact_sources: dict[str, str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Split example/index/trace artifacts (artifact_id -> source case_id) into (accessible, denied) for the optimizer.

        Only artifacts sourced from dev cases are accessible; sealed, restricted and unknown sources fail closed.
        """
        allowed: list[str] = []
        denied: list[str] = []
        for artifact_id, case_id in sorted(artifact_sources.items()):
            case = self._cases.get(case_id)
            (allowed if case is not None and case.split == "dev" else denied).append(artifact_id)
        return tuple(allowed), tuple(denied)
