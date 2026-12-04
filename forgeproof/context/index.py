"""Immutable scoped source index with transactional per-attempt overlay invalidation and telemetry (T103: AT-M2, AT-F03)."""
from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json
from forgeproof.core.data_scope import DataScopeViolationError

VALID_EDGE_KINDS = frozenset({"static", "dynamic_unknown", "generated_unknown"})


@dataclass(frozen=True)
class IndexedSymbol:
    symbol: str
    file_path: str
    compartment: str
    source_id: str
    definition: str
    edge_kind: str = "static"  # "static" | "dynamic_unknown" | "generated_unknown"


@dataclass(frozen=True)
class LookupResult:
    symbol: str
    status: str  # "FOUND" | "NOT_FOUND" | "UNKNOWN"
    entries: tuple[IndexedSymbol, ...]
    from_overlay: bool
    reason: str


@dataclass(frozen=True)
class IndexTelemetryReport:
    queries: int
    p95_memory_bytes: int
    p95_lookup_ms: float
    exact_matches: int
    false_positives: int
    unknown_edges_reported: int
    accuracy: float


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return float(ordered[idx])


class ImmutableScopedSourceIndex:
    """Read-only base source index shared across candidates with compartment isolation (AT-M2)."""

    def __init__(self, base_revision: str, symbols: tuple[IndexedSymbol, ...]):
        if not base_revision:
            raise ValueError("base_revision required")
        self.base_revision = base_revision
        self._symbols: tuple[IndexedSymbol, ...] = tuple(symbols)
        self._by_symbol: dict[str, tuple[IndexedSymbol, ...]] = {}
        grouped: dict[str, list[IndexedSymbol]] = {}
        for item in self._symbols:
            grouped.setdefault(item.symbol, []).append(item)
        for sym, items in grouped.items():
            self._by_symbol[sym] = tuple(items)
        raw = canonical_json(
            [
                {
                    "symbol": s.symbol,
                    "file_path": s.file_path,
                    "compartment": s.compartment,
                    "source_id": s.source_id,
                    "definition": s.definition,
                    "edge_kind": s.edge_kind,
                }
                for s in self._symbols
            ]
        )
        self.index_digest = hashlib.sha256(b"forgeproof.index.v1\x00" + raw).hexdigest()
        self.base_memory_bytes = len(raw)

    def open_attempt_overlay(
        self,
        *,
        attempt_id: str,
        allowed_compartments: frozenset[str],
        live_active_sources: frozenset[str],
    ) -> "AttemptIndexOverlay":
        return AttemptIndexOverlay(
            base_index=self,
            attempt_id=attempt_id,
            allowed_compartments=allowed_compartments,
            live_active_sources=live_active_sources,
        )

    def raw_lookup(self, symbol: str) -> tuple[IndexedSymbol, ...]:
        return self._by_symbol.get(symbol, ())


class AttemptIndexOverlay:
    """Per-attempt mutable overlay that atomically validates & replaces file entries without leaking across attempts or compartments."""

    def __init__(
        self,
        *,
        base_index: ImmutableScopedSourceIndex,
        attempt_id: str,
        allowed_compartments: frozenset[str],
        live_active_sources: frozenset[str],
    ):
        if not attempt_id:
            raise ValueError("attempt_id required")
        self.base_index = base_index
        self.attempt_id = attempt_id
        self.allowed_compartments = frozenset(allowed_compartments)
        self.live_active_sources = frozenset(live_active_sources)
        self._invalidated_files: set[tuple[str, str, str]] = set()
        self._overlay_symbols: dict[str, list[IndexedSymbol]] = {}
        self._memory_samples: list[float] = [float(base_index.base_memory_bytes)]
        self._latency_ms_samples: list[float] = []

    def edit_file(
        self,
        *,
        file_path: str,
        compartment: str,
        source_id: str,
        updated_symbols: tuple[IndexedSymbol, ...],
    ) -> None:
        """Atomically validate the complete edit batch BEFORE mutating overlay or invalidating base entries."""
        if not file_path:
            raise ValueError("file_path required")
        if compartment not in self.allowed_compartments:
            raise DataScopeViolationError(f"overlay edit outside allowed compartments: {compartment}")
        if source_id not in self.live_active_sources:
            raise DataScopeViolationError(f"overlay edit on revoked/inactive source: {source_id}")

        # Validate the ENTIRE replacement batch before applying any mutation.
        validated_batch: list[IndexedSymbol] = []
        for sym_entry in updated_symbols:
            if not isinstance(sym_entry, IndexedSymbol):
                raise ValueError("updated_symbols must contain IndexedSymbol instances")
            if sym_entry.compartment not in self.allowed_compartments or sym_entry.compartment != compartment:
                raise DataScopeViolationError(
                    f"edited symbol '{sym_entry.symbol}' crosses compartment boundary "
                    f"('{sym_entry.compartment}' != '{compartment}')"
                )
            if sym_entry.source_id not in self.live_active_sources or sym_entry.source_id != source_id:
                raise DataScopeViolationError(
                    f"edited symbol '{sym_entry.symbol}' crosses source boundary "
                    f"('{sym_entry.source_id}' != '{source_id}')"
                )
            if sym_entry.file_path != file_path:
                raise ValueError(
                    f"edited symbol '{sym_entry.symbol}' file_path '{sym_entry.file_path}' != '{file_path}'"
                )
            if sym_entry.edge_kind not in VALID_EDGE_KINDS:
                raise ValueError(f"invalid edge_kind '{sym_entry.edge_kind}'")
            validated_batch.append(sym_entry)

        # Build replacement overlay dictionary atomically and swap.
        new_overlay: dict[str, list[IndexedSymbol]] = {}
        for sym, entries in self._overlay_symbols.items():
            remaining = [
                s for s in entries if (s.compartment, s.source_id, s.file_path) != (compartment, source_id, file_path)
            ]
            if remaining:
                new_overlay[sym] = remaining
        for sym_entry in validated_batch:
            new_overlay.setdefault(sym_entry.symbol, []).append(sym_entry)

        self._invalidated_files.add((compartment, source_id, file_path))
        self._overlay_symbols = new_overlay

        overlay_bytes = sum(
            len(s.symbol) + len(s.file_path) + len(s.definition)
            for items in self._overlay_symbols.values()
            for s in items
        )
        self._memory_samples.append(float(self.base_index.base_memory_bytes + overlay_bytes))

    def lookup(
        self,
        symbol: str,
        *,
        live_active_sources: frozenset[str] | None = None,
        requested_compartment: str | None = None,
    ) -> LookupResult:
        """Query overlay first, then non-invalidated base entries, honoring requested_compartment strictly."""
        start = time.perf_counter()
        # A caller may only narrow the opened view (e.g. a source ACL revoked since); never widen it.
        active_sources = (
            self.live_active_sources & frozenset(live_active_sources)
            if live_active_sources is not None
            else self.live_active_sources
        )
        if requested_compartment is not None and requested_compartment not in self.allowed_compartments:
            raise DataScopeViolationError(f"compartment '{requested_compartment}' not permitted in this view")

        target_compartments = (
            frozenset({requested_compartment}) if requested_compartment is not None else self.allowed_compartments
        )

        overlay_hits = [
            s
            for s in self._overlay_symbols.get(symbol, ())
            if s.compartment in target_compartments and s.source_id in active_sources
        ]
        # Unedited base entries stay visible beside overlay entries (same name may be defined in several files).
        base_hits = [
            s
            for s in self.base_index.raw_lookup(symbol)
            if (s.compartment, s.source_id, s.file_path) not in self._invalidated_files
            and s.compartment in target_compartments
            and s.source_id in active_sources
        ]
        res = self._classify_hits(symbol, tuple(overlay_hits + base_hits), from_overlay=bool(overlay_hits))

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        self._latency_ms_samples.append(elapsed_ms)
        return res

    @staticmethod
    def _classify_hits(symbol: str, hits: tuple[IndexedSymbol, ...], *, from_overlay: bool) -> LookupResult:
        if not hits:
            return LookupResult(symbol, "NOT_FOUND", (), from_overlay, "no visible symbol in current view")
        if any(h.edge_kind != "static" for h in hits):
            return LookupResult(
                symbol,
                "UNKNOWN",
                hits,
                from_overlay,
                "dynamic or generated edge requires direct source inspection",
            )
        return LookupResult(symbol, "FOUND", hits, from_overlay, "resolved")

    def measure_telemetry(
        self,
        ground_truth: dict[str, str | None],
        *,
        live_active_sources: frozenset[str] | None = None,
    ) -> IndexTelemetryReport:
        """Evaluate retrieval accuracy vs ground truth (including explicit UNKNOWN edges) and compute p95 metrics.

        p95_memory_bytes is a deterministic payload-size estimate (canonical base bytes plus overlay text bytes), not
        process RSS; p95_lookup_ms is measured wall time. Neither is a production capacity measurement.
        """
        exact = 0
        false_pos = 0
        unknowns = 0
        for sym, expected_def in ground_truth.items():
            res = self.lookup(sym, live_active_sources=live_active_sources)
            if res.status == "UNKNOWN":
                unknowns += 1
                if expected_def == "UNKNOWN":
                    exact += 1
            elif expected_def is None:
                if res.status == "NOT_FOUND":
                    exact += 1
                else:
                    false_pos += 1
            else:
                if res.status == "FOUND" and any(e.definition == expected_def for e in res.entries):
                    exact += 1
                elif res.status == "FOUND":
                    false_pos += 1

        total = max(1, len(ground_truth))
        return IndexTelemetryReport(
            queries=len(ground_truth),
            p95_memory_bytes=int(_p95(self._memory_samples)),
            p95_lookup_ms=round(_p95(self._latency_ms_samples), 4),
            exact_matches=exact,
            false_positives=false_pos,
            unknown_edges_reported=unknowns,
            accuracy=round(exact / total, 4),
        )
