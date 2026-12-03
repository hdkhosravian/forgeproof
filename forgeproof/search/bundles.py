"""Module bundle edges, pruned archive, archive reopening, and joint verification (T082, T083: AT-R07, AT-M1)."""
from __future__ import annotations

import hashlib
import itertools
from dataclasses import dataclass
from typing import Callable

from forgeproof.core.canonical import canonical_json


@dataclass(frozen=True)
class ModuleCandidate:
    module_name: str
    candidate_id: str
    local_rank: int
    interface_signature: str
    patch_bytes: bytes


@dataclass(frozen=True)
class ArchivedPrune:
    module_name: str
    candidate_id: str
    scoped_reason: str


@dataclass(frozen=True)
class VerifiedBundle:
    bundle_id: str
    selected_modules: dict[str, str]  # module_name -> candidate_id
    glue_digest: str
    rebuilt_tree_digest: str
    verified: bool


@dataclass(frozen=True)
class BundleSearchOutcome:
    status: str  # "VERIFIED_BUNDLE" | "BUDGET_EXHAUSTED_UNEXPLORED" | "NO_COMPATIBLE_BUNDLE"
    bundle: VerifiedBundle | None
    reopened_candidates: tuple[str, ...]
    unexplored_combinations: tuple[dict[str, str], ...]
    evaluations_used: int


class BundleArchive:
    """Persists module candidates, bundle edges, exact glue, and pruned candidates for reopening."""

    def __init__(self) -> None:
        self.active: dict[str, list[ModuleCandidate]] = {}
        self.archived: dict[str, list[tuple[ModuleCandidate, ArchivedPrune]]] = {}
        self.edges: list[tuple[str, str, str]] = []  # (mod_a, mod_b, shared_interface)

    def add_edge(self, mod_a: str, mod_b: str, shared_interface: str) -> None:
        self.edges.append((mod_a, mod_b, shared_interface))

    def register_candidate(self, cand: ModuleCandidate, *, pruned_reason: str | None = None) -> None:
        if pruned_reason is not None:
            self.archived.setdefault(cand.module_name, []).append(
                (cand, ArchivedPrune(cand.module_name, cand.candidate_id, pruned_reason))
            )
        else:
            self.active.setdefault(cand.module_name, []).append(cand)

    def reopen_for_interface_conflict(self, modules: tuple[str, ...]) -> tuple[str, ...]:
        """Promote archived lower-ranked candidates back into active pool on shared counterexample."""
        reopened: list[str] = []
        for mod in modules:
            items = self.archived.pop(mod, [])
            for cand, _prune in items:
                self.active.setdefault(mod, []).append(cand)
                reopened.append(cand.candidate_id)
        return tuple(reopened)

    def resolve_and_verify_bundle(
        self,
        *,
        merge_base_oid: str,
        glue_bytes: bytes,
        budget: int,
        verify_joint_fn: Callable[[dict[str, ModuleCandidate], bytes], bool],
    ) -> BundleSearchOutcome:
        """Try local winners first; on shared-interface failure reopen archive and verify compatible bundle under finite budget."""
        if budget < 1:
            raise ValueError("budget must be >= 1")
        modules = sorted(self.active.keys() | self.archived.keys())
        reopened: list[str] = []
        used = 0
        tried_keys: set[tuple[tuple[str, str], ...]] = set()
        glue_digest = hashlib.sha256(glue_bytes).hexdigest()

        def evaluate_combo(combo: dict[str, ModuleCandidate]) -> VerifiedBundle | None:
            nonlocal used
            key = tuple((m, combo[m].candidate_id) for m in modules)
            if key in tried_keys:
                return None
            tried_keys.add(key)
            used += 1
            if verify_joint_fn(combo, glue_bytes):
                manifest = {
                    "base": merge_base_oid,
                    "glue": glue_digest,
                    "modules": {m: hashlib.sha256(combo[m].patch_bytes).hexdigest() for m in modules},
                }
                tree_digest = hashlib.sha256(b"forgeproof.bundle.v1\x00" + canonical_json(manifest)).hexdigest()
                return VerifiedBundle(
                    bundle_id=f"bundle-{tree_digest[:12]}",
                    selected_modules={m: combo[m].candidate_id for m in modules},
                    glue_digest=glue_digest,
                    rebuilt_tree_digest=tree_digest,
                    verified=True,
                )
            return None

        # Phase 1: Try active (top local winners) combinations.
        active_lists = [sorted(self.active.get(m, []), key=lambda c: c.local_rank) for m in modules]
        for prod in itertools.product(*active_lists):
            if used >= budget:
                break
            combo = {m: c for m, c in zip(modules, prod)}
            verified = evaluate_combo(combo)
            if verified is not None:
                return BundleSearchOutcome("VERIFIED_BUNDLE", verified, tuple(reopened), (), used)

        # Phase 2: Local winners disagreed -> reopen archived alternatives on shared interface!
        reopened.extend(self.reopen_for_interface_conflict(tuple(modules)))
        full_lists = [sorted(self.active.get(m, []), key=lambda c: c.local_rank) for m in modules]
        all_combos = list(itertools.product(*full_lists))

        unexplored: list[dict[str, str]] = []
        for prod in all_combos:
            combo = {m: c for m, c in zip(modules, prod)}
            key = tuple((m, combo[m].candidate_id) for m in modules)
            if key in tried_keys:
                continue
            if used >= budget:
                unexplored.append({m: combo[m].candidate_id for m in modules})
                continue
            verified = evaluate_combo(combo)
            if verified is not None:
                return BundleSearchOutcome("VERIFIED_BUNDLE", verified, tuple(reopened), (), used)

        if unexplored:
            return BundleSearchOutcome(
                status="BUDGET_EXHAUSTED_UNEXPLORED",
                bundle=None,
                reopened_candidates=tuple(reopened),
                unexplored_combinations=tuple(unexplored),
                evaluations_used=used,
            )
        return BundleSearchOutcome(
            status="NO_COMPATIBLE_BUNDLE",
            bundle=None,
            reopened_candidates=tuple(reopened),
            unexplored_combinations=(),
            evaluations_used=used,
        )
