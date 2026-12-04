"""Immutable incumbent conservation and candidate design ancestry DAG (T074: AT-S2, AT-F07)."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CandidateNode:
    candidate_id: str
    task: str
    patch_digest: str
    subject_digest: str
    mechanism_family: str
    parent_ids: tuple[str, ...]
    exposure_ids: tuple[str, ...]
    eligible: bool
    mandatory_passed: bool
    metrics: dict[str, float]


class SearchAncestryStore:
    """Persists immutable passing incumbents and design ancestry across restarts and failed branches."""

    def __init__(self, db_path: str | Path):
        self.conn = sqlite3.connect(str(db_path), isolation_level=None)
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS search_candidates (
                candidate_id TEXT PRIMARY KEY,
                task TEXT NOT NULL,
                patch_digest TEXT NOT NULL,
                subject_digest TEXT NOT NULL,
                mechanism_family TEXT NOT NULL,
                parent_ids_json TEXT NOT NULL,
                exposure_ids_json TEXT NOT NULL,
                eligible INTEGER NOT NULL,
                mandatory_passed INTEGER NOT NULL,
                metrics_json TEXT NOT NULL
            )"""
        )
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS search_incumbents (
                task TEXT PRIMARY KEY,
                candidate_id TEXT NOT NULL REFERENCES search_candidates(candidate_id)
            )"""
        )

    def close(self) -> None:
        self.conn.close()

    def record_candidate(self, node: CandidateNode) -> CandidateNode:
        """Record candidate immutably; never overwrites an existing eligible incumbent with a failed branch.

        Re-recording an identical candidate is idempotent; reusing a candidate_id with different immutable
        content is rejected instead of being silently ignored.
        """
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO search_candidates VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    node.candidate_id,
                    node.task,
                    node.patch_digest,
                    node.subject_digest,
                    node.mechanism_family,
                    json.dumps(list(node.parent_ids)),
                    json.dumps(list(node.exposure_ids)),
                    1 if node.eligible else 0,
                    1 if node.mandatory_passed else 0,
                    json.dumps(node.metrics, sort_keys=True),
                ),
            )
            stored = self.get_candidate(node.candidate_id)
            assert stored is not None
            immutable = ("task", "patch_digest", "subject_digest", "mechanism_family", "parent_ids", "exposure_ids")
            if any(getattr(stored, f) != getattr(node, f) for f in immutable) or (
                json.dumps(stored.metrics, sort_keys=True) != json.dumps(node.metrics, sort_keys=True)
            ):
                raise ValueError(f"candidate_id '{node.candidate_id}' already recorded with different immutable content")
            # Incumbent eligibility follows the STORED row (a later invalidation must not be undone by a replay).
            if stored.eligible and stored.mandatory_passed:
                existing = self.conn.execute(
                    "SELECT candidate_id FROM search_incumbents WHERE task=?", (stored.task,)
                ).fetchone()
                if existing is None:
                    self.conn.execute(
                        "INSERT INTO search_incumbents(task, candidate_id) VALUES (?, ?)",
                        (stored.task, stored.candidate_id),
                    )
            self.conn.execute("COMMIT")
            return stored
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    def promote_incumbent(self, task: str, candidate_id: str) -> None:
        node = self.get_candidate(candidate_id)
        if node is None or node.task != task or not (node.eligible and node.mandatory_passed):
            raise ValueError("only verified eligible candidate may become incumbent")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "INSERT OR REPLACE INTO search_incumbents(task, candidate_id) VALUES (?, ?)",
                (task, candidate_id),
            )
            self.conn.execute("COMMIT")
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    def invalidate_incumbent(self, task: str, candidate_id: str) -> None:
        """Mark candidate ineligible (e.g. confirmed contradiction) and clear incumbent if it matches."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE search_candidates SET eligible=0 WHERE task=? AND candidate_id=?",
                (task, candidate_id),
            )
            self.conn.execute(
                "DELETE FROM search_incumbents WHERE task=? AND candidate_id=?",
                (task, candidate_id),
            )
            self.conn.execute("COMMIT")
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    def get_candidate(self, candidate_id: str) -> CandidateNode | None:
        row = self.conn.execute(
            "SELECT * FROM search_candidates WHERE candidate_id=?", (candidate_id,)
        ).fetchone()
        return self._row_to_node(row) if row else None

    def get_incumbent(self, task: str) -> CandidateNode | None:
        row = self.conn.execute(
            """SELECT c.* FROM search_incumbents i
               JOIN search_candidates c ON c.candidate_id = i.candidate_id
               WHERE i.task=? AND c.eligible=1 AND c.mandatory_passed=1""",
            (task,),
        ).fetchone()
        return self._row_to_node(row) if row else None

    def list_candidates(self, task: str) -> list[CandidateNode]:
        rows = self.conn.execute(
            "SELECT * FROM search_candidates WHERE task=? ORDER BY candidate_id", (task,)
        ).fetchall()
        return [self._row_to_node(r) for r in rows]

    def _ancestors(self, candidate_id: str) -> set[str]:
        """Candidate plus all transitive parents (iterative; unknown parent ids still count as shared ancestry)."""
        seen: set[str] = set()
        stack = [candidate_id]
        while stack:
            cid = stack.pop()
            if cid in seen:
                continue
            seen.add(cid)
            node = self.get_candidate(cid)
            if node is not None:
                stack.extend(node.parent_ids)
        return seen

    def _inherited_exposures(self, ancestor_ids: set[str]) -> set[str]:
        exposures: set[str] = set()
        for cid in ancestor_ids:
            node = self.get_candidate(cid)
            if node is not None:
                exposures.update(node.exposure_ids)
        return exposures

    def are_design_independent(self, cand_a: str, cand_b: str) -> bool:
        """False if candidates share mechanism family, ancestry, patch digest, or direct/inherited cross-branch exposure."""
        a = self.get_candidate(cand_a)
        b = self.get_candidate(cand_b)
        if a is None or b is None:
            return False
        if (
            a.candidate_id == b.candidate_id
            or a.patch_digest == b.patch_digest
            or a.subject_digest == b.subject_digest  # copied branch yielding the identical subject
        ):
            return False
        if a.mechanism_family == b.mechanism_family:
            return False
        anc_a = self._ancestors(a.candidate_id)
        anc_b = self._ancestors(b.candidate_id)
        if anc_a & anc_b:
            return False
        if self._inherited_exposures(anc_a) & self._inherited_exposures(anc_b):
            return False
        return True

    def count_distinct_eligible_approaches(self, task: str) -> int:
        """Exact permutation-invariant maximum independent set size over pairwise design-independent eligible candidates."""
        eligible = [c for c in self.list_candidates(task) if c.eligible and c.mandatory_passed]
        n = len(eligible)
        if n <= 1:
            return n

        # Precompute compatibility bitmasks (bit j set iff i and j are design-independent).
        compat: list[int] = [0] * n
        for i in range(n):
            mask = 0
            for j in range(n):
                if i != j and self.are_design_independent(eligible[i].candidate_id, eligible[j].candidate_id):
                    mask |= 1 << j
            compat[i] = mask

        best = 0

        def _search(candidates_mask: int, chosen_size: int) -> None:
            nonlocal best
            if chosen_size > best:
                best = chosen_size
            if candidates_mask == 0:
                return
            if chosen_size + candidates_mask.bit_count() <= best:
                return
            # Branch on lowest set bit vertex v: either include v or exclude v.
            lsb = candidates_mask & -candidates_mask
            v = lsb.bit_length() - 1
            rest = candidates_mask ^ lsb
            _search(rest & compat[v], chosen_size + 1)
            _search(rest, chosen_size)

        _search((1 << n) - 1, 0)
        return best

    @staticmethod
    def _row_to_node(row) -> CandidateNode:
        return CandidateNode(
            candidate_id=row[0],
            task=row[1],
            patch_digest=row[2],
            subject_digest=row[3],
            mechanism_family=row[4],
            parent_ids=tuple(json.loads(row[5])),
            exposure_ids=tuple(json.loads(row[6])),
            eligible=bool(row[7]),
            mandatory_passed=bool(row[8]),
            metrics=json.loads(row[9]),
        )
