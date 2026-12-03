"""Module bundle edges, pruned archive, archive reopening, and joint verification (T082, T083: AT-R07, AT-M1)."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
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
class JointVerificationEvidence:
    """Typed independently signed joint build+verification evidence bound to the exact integrated tree."""

    rebuilt_tree_digest: str
    sealed_product_digest: str
    build_record_digest: str
    verifier_receipt: WitnessedReceipt


@dataclass(frozen=True)
class VerifiedBundle:
    bundle_id: str
    selected_modules: dict[str, str]  # module_name -> candidate_id
    glue_digest: str
    rebuilt_tree_digest: str
    verified: bool
    sealed_product_digest: str = ""
    build_record_digest: str = ""


@dataclass(frozen=True)
class BundleSearchOutcome:
    status: str  # "VERIFIED_BUNDLE" | "BUDGET_EXHAUSTED_UNEXPLORED" | "NO_COMPATIBLE_BUNDLE"
    bundle: VerifiedBundle | None
    reopened_candidates: tuple[str, ...]
    unexplored_combinations: tuple[dict[str, str], ...]
    evaluations_used: int
    has_more_unexplored: bool = False
    next_cursor: int = 0


def compute_integrated_tree_digest(
    *,
    merge_base_oid: str,
    glue_bytes: bytes,
    combo: dict[str, ModuleCandidate],
) -> str:
    """Compute the canonical digest binding merge base, glue bytes, and exact selected module patches."""
    modules = sorted(combo.keys())
    manifest = {
        "base": merge_base_oid,
        "glue": hashlib.sha256(glue_bytes).hexdigest(),
        "modules": {m: hashlib.sha256(combo[m].patch_bytes).hexdigest() for m in modules},
    }
    return hashlib.sha256(b"forgeproof.bundle.v1\x00" + canonical_json(manifest)).hexdigest()


class BundleArchive:
    """Persists module candidates, bundle edges, exact glue, pruned candidates, and search cursor."""

    def __init__(self, *, storage_path: str | Path | None = None) -> None:
        self.storage_path = Path(storage_path) if storage_path is not None else None
        self.active: dict[str, list[ModuleCandidate]] = {}
        self.archived: dict[str, list[tuple[ModuleCandidate, ArchivedPrune]]] = {}
        self.edges: list[tuple[str, str, str]] = []  # (mod_a, mod_b, shared_interface)
        self.tried_keys: set[tuple[tuple[str, str], ...]] = set()
        self.cursor: int = 0
        if self.storage_path is not None and self.storage_path.is_file():
            self._load()

    def _save(self) -> None:
        if self.storage_path is None:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "active": {
                mod: [
                    {
                        "module_name": c.module_name,
                        "candidate_id": c.candidate_id,
                        "local_rank": c.local_rank,
                        "interface_signature": c.interface_signature,
                        "patch_b64": base64.b64encode(c.patch_bytes).decode("ascii"),
                    }
                    for c in cands
                ]
                for mod, cands in self.active.items()
            },
            "archived": {
                mod: [
                    {
                        "candidate": {
                            "module_name": c.module_name,
                            "candidate_id": c.candidate_id,
                            "local_rank": c.local_rank,
                            "interface_signature": c.interface_signature,
                            "patch_b64": base64.b64encode(c.patch_bytes).decode("ascii"),
                        },
                        "scoped_reason": pr.scoped_reason,
                    }
                    for c, pr in items
                ]
                for mod, items in self.archived.items()
            },
            "edges": [list(e) for e in self.edges],
            "tried_keys": [[[m, cid] for m, cid in sorted(k)] for k in sorted(self.tried_keys)],
            "cursor": self.cursor,
        }
        tmp = self.storage_path.parent / f".{self.storage_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
        tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.storage_path)

    def _load(self) -> None:
        assert self.storage_path is not None
        data = json.loads(self.storage_path.read_text(encoding="utf-8"))
        self.active = {
            mod: [
                ModuleCandidate(
                    module_name=c["module_name"],
                    candidate_id=c["candidate_id"],
                    local_rank=int(c["local_rank"]),
                    interface_signature=c["interface_signature"],
                    patch_bytes=base64.b64decode(c["patch_b64"].encode("ascii")),
                )
                for c in cands
            ]
            for mod, cands in data.get("active", {}).items()
        }
        self.archived = {
            mod: [
                (
                    ModuleCandidate(
                        module_name=item["candidate"]["module_name"],
                        candidate_id=item["candidate"]["candidate_id"],
                        local_rank=int(item["candidate"]["local_rank"]),
                        interface_signature=item["candidate"]["interface_signature"],
                        patch_bytes=base64.b64decode(item["candidate"]["patch_b64"].encode("ascii")),
                    ),
                    ArchivedPrune(
                        item["candidate"]["module_name"],
                        item["candidate"]["candidate_id"],
                        item["scoped_reason"],
                    ),
                )
                for item in items
            ]
            for mod, items in data.get("archived", {}).items()
        }
        self.edges = [(e[0], e[1], e[2]) for e in data.get("edges", [])]
        self.tried_keys = {
            tuple((pair[0], pair[1]) for pair in key)
            for key in data.get("tried_keys", [])
        }
        self.cursor = int(data.get("cursor", 0))

    def add_edge(self, mod_a: str, mod_b: str, shared_interface: str) -> None:
        self.edges.append((mod_a, mod_b, shared_interface))
        self._save()

    def register_candidate(self, cand: ModuleCandidate, *, pruned_reason: str | None = None) -> None:
        if pruned_reason is not None:
            self.archived.setdefault(cand.module_name, []).append(
                (cand, ArchivedPrune(cand.module_name, cand.candidate_id, pruned_reason))
            )
        else:
            self.active.setdefault(cand.module_name, []).append(cand)
        self._save()

    def reopen_for_interface_conflict(self, modules: tuple[str, ...]) -> tuple[str, ...]:
        """Promote archived lower-ranked candidates back into active pool on shared counterexample."""
        reopened: list[str] = []
        for mod in modules:
            items = self.archived.pop(mod, [])
            for cand, _prune in items:
                self.active.setdefault(mod, []).append(cand)
                reopened.append(cand.candidate_id)
        if reopened:
            self._save()
        return tuple(reopened)

    @staticmethod
    def _validate_joint_evidence(
        *,
        evidence: JointVerificationEvidence,
        expected_tree_digest: str,
        selected_modules: dict[str, str],
        trust: TrustCustodian | None,
    ) -> bool:
        if not isinstance(evidence, JointVerificationEvidence):
            return False
        if evidence.rebuilt_tree_digest != expected_tree_digest:
            return False
        if not evidence.sealed_product_digest or not evidence.build_record_digest:
            return False
        if trust is None:
            return False
        try:
            trust.verify_receipt(
                evidence.verifier_receipt,
                expected_role="verifier",
                require_current_unrevoked=True,
            )
        except TrustCustodyError:
            return False
        body = evidence.verifier_receipt.body
        if body.get("outcome") != "PASS":
            return False
        if body.get("subject") != evidence.sealed_product_digest:
            return False
        if body.get("tree_digest") != expected_tree_digest:
            return False
        if body.get("build_digest") != evidence.build_record_digest:
            return False
        if "modules" in body and body.get("modules") != selected_modules:
            return False
        return True

    def resolve_and_verify_bundle(
        self,
        *,
        merge_base_oid: str,
        glue_bytes: bytes,
        budget: int,
        verify_joint_fn: Callable[[dict[str, ModuleCandidate], bytes], bool | JointVerificationEvidence | None],
        trust: TrustCustodian | None = None,
        require_signed_evidence: bool = False,
        max_unexplored_report: int = 32,
    ) -> BundleSearchOutcome:
        """Try local winners first; on shared-interface failure reopen archive and verify compatible bundle under finite budget."""
        if budget < 1:
            raise ValueError("budget must be >= 1")
        if max_unexplored_report < 1:
            raise ValueError("max_unexplored_report must be >= 1")
        strict_evidence = require_signed_evidence or trust is not None
        modules = sorted(self.active.keys() | self.archived.keys())
        reopened: list[str] = []
        used = 0
        glue_digest = hashlib.sha256(glue_bytes).hexdigest()

        def evaluate_combo(combo: dict[str, ModuleCandidate]) -> VerifiedBundle | None:
            nonlocal used
            key = tuple((m, combo[m].candidate_id) for m in modules)
            if key in self.tried_keys:
                return None
            self.tried_keys.add(key)
            used += 1
            self.cursor += 1
            expected_tree = compute_integrated_tree_digest(
                merge_base_oid=merge_base_oid,
                glue_bytes=glue_bytes,
                combo=combo,
            )
            selected = {m: combo[m].candidate_id for m in modules}
            raw_res = verify_joint_fn(combo, glue_bytes)
            if isinstance(raw_res, JointVerificationEvidence):
                if not self._validate_joint_evidence(
                    evidence=raw_res,
                    expected_tree_digest=expected_tree,
                    selected_modules=selected,
                    trust=trust,
                ):
                    return None
                return VerifiedBundle(
                    bundle_id=f"bundle-{expected_tree[:12]}",
                    selected_modules=selected,
                    glue_digest=glue_digest,
                    rebuilt_tree_digest=expected_tree,
                    verified=True,
                    sealed_product_digest=raw_res.sealed_product_digest,
                    build_record_digest=raw_res.build_record_digest,
                )
            if strict_evidence:
                # Plain booleans cannot establish verified joint build/verification under strict custody.
                return None
            if raw_res is True:
                return VerifiedBundle(
                    bundle_id=f"bundle-{expected_tree[:12]}",
                    selected_modules=selected,
                    glue_digest=glue_digest,
                    rebuilt_tree_digest=expected_tree,
                    verified=True,
                )
            return None

        # Phase 1: Try active (top local winners) combinations lazily.
        active_lists = [sorted(self.active.get(m, []), key=lambda c: c.local_rank) for m in modules]
        if all(active_lists):
            for prod in itertools.product(*active_lists):
                if used >= budget:
                    break
                combo = {m: c for m, c in zip(modules, prod)}
                verified = evaluate_combo(combo)
                if verified is not None:
                    self._save()
                    return BundleSearchOutcome("VERIFIED_BUNDLE", verified, tuple(reopened), (), used, False, self.cursor)

        # Phase 2: Local winners disagreed -> reopen archived alternatives on shared interface lazily!
        reopened.extend(self.reopen_for_interface_conflict(tuple(modules)))
        full_lists = [sorted(self.active.get(m, []), key=lambda c: c.local_rank) for m in modules]

        unexplored: list[dict[str, str]] = []
        has_more_unexplored = False
        if all(full_lists):
            for prod in itertools.product(*full_lists):
                combo = {m: c for m, c in zip(modules, prod)}
                key = tuple((m, combo[m].candidate_id) for m in modules)
                if key in self.tried_keys:
                    continue
                if used >= budget:
                    if len(unexplored) < max_unexplored_report:
                        unexplored.append({m: combo[m].candidate_id for m in modules})
                    else:
                        has_more_unexplored = True
                        break
                    continue
                verified = evaluate_combo(combo)
                if verified is not None:
                    self._save()
                    return BundleSearchOutcome("VERIFIED_BUNDLE", verified, tuple(reopened), (), used, False, self.cursor)

        self._save()
        if unexplored or has_more_unexplored:
            return BundleSearchOutcome(
                status="BUDGET_EXHAUSTED_UNEXPLORED",
                bundle=None,
                reopened_candidates=tuple(reopened),
                unexplored_combinations=tuple(unexplored),
                evaluations_used=used,
                has_more_unexplored=has_more_unexplored,
                next_cursor=self.cursor,
            )
        return BundleSearchOutcome(
            status="NO_COMPATIBLE_BUNDLE",
            bundle=None,
            reopened_candidates=tuple(reopened),
            unexplored_combinations=(),
            evaluations_used=used,
            has_more_unexplored=False,
            next_cursor=self.cursor,
        )
