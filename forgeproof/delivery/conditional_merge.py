"""Future conditional merge interface behind explicit separate destination authority grant (T107: AT-N06, AT-X3, AT-M1)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.core.canonical import canonical_json


@dataclass(frozen=True)
class DestinationAuthorityGrant:
    grant_id: str
    repo: str
    target_ref: str
    authorized_principal: str
    enabled: bool = False  # Disabled by default; requires separate explicit destination authority grant.
    revoked: bool = False


@dataclass(frozen=True)
class VerifiedMergeCandidate:
    task_id: str
    subject_digest: str
    verified_tree_digest: str
    expected_prior_oid: str
    candidate_tree_digest: str
    receipt_verified: bool
    receipt_revoked: bool = False


@dataclass(frozen=True)
class NewVerificationSubjectRequirement:
    task_id: str
    new_base_oid: str
    previous_subject_digest: str
    candidate_tree_digest: str
    required_subject_id: str
    reason: str


@dataclass(frozen=True)
class ConditionalMergeResult:
    status: str  # "MERGED" | "REJECTED_DISABLED" | "REJECTED_UNAUTHORIZED" | "REJECTED_PREDECESSOR_ADVANCED" | "REJECTED_TREE_MISMATCH"
    repo: str
    target_ref: str
    resulting_oid: str
    new_subject_requirement: NewVerificationSubjectRequirement | None
    reason: str


class ConditionalMergeDestination:
    """Repository destination enforcing disabled-by-default grant, exact predecessor CAS, and verified tree binding."""

    def __init__(self, journal: AuthorityJournal, *, repo: str, target_ref: str, initial_oid: str):
        if not repo or not target_ref or not initial_oid:
            raise ValueError("repo, target_ref, and initial_oid required")
        self.journal = journal
        self.repo = repo
        self.target_ref = target_ref
        self.current_oid = initial_oid
        self._grants: dict[str, DestinationAuthorityGrant] = {}
        self._committed_ops: dict[str, tuple[str, ConditionalMergeResult]] = {}
        self._replay_from_journal()

    def _replay_from_journal(self) -> None:
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.event_type != "CONDITIONAL_MERGE_COMMITTED":
                continue
            p = entry.body
            if p.get("repo") != self.repo or p.get("target_ref") != self.target_ref:
                continue
            new_oid = str(p.get("new_oid", ""))
            intent_fp = str(p.get("intent_fp", ""))
            if new_oid:
                self.current_oid = new_oid
                res = ConditionalMergeResult(
                    status="MERGED",
                    repo=self.repo,
                    target_ref=self.target_ref,
                    resulting_oid=new_oid,
                    new_subject_requirement=None,
                    reason="CAS succeeded for authorized verified tree",
                )
                self._committed_ops[entry.operation_key] = (intent_fp, res)

    def install_grant(self, grant: DestinationAuthorityGrant) -> None:
        self._grants[grant.grant_id] = grant

    def advance_ref_externally(self, new_oid: str) -> None:
        """Simulate branch/main moving after packet verification (AT-N06, AT-X3)."""
        if not new_oid or new_oid == self.current_oid:
            raise ValueError("new_oid must advance ref")
        self.current_oid = new_oid

    def conditional_merge(
        self,
        *,
        grant_id: str | None,
        principal: str,
        candidate: VerifiedMergeCandidate,
        operation_key: str,
    ) -> ConditionalMergeResult:
        """Attempt CAS conditional merge; reject disabled/unauthorized requests, mismatched trees, or moved predecessors."""
        if grant_id is None or grant_id not in self._grants:
            return ConditionalMergeResult(
                status="REJECTED_DISABLED",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=None,
                reason="conditional merge disabled by default without explicit destination authority grant",
            )
        grant = self._grants[grant_id]
        if not grant.enabled:
            return ConditionalMergeResult(
                status="REJECTED_DISABLED",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=None,
                reason="destination authority grant is not enabled",
            )
        if (
            grant.revoked
            or grant.repo != self.repo
            or grant.target_ref != self.target_ref
            or grant.authorized_principal != principal
        ):
            return ConditionalMergeResult(
                status="REJECTED_UNAUTHORIZED",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=None,
                reason="destination grant revoked or scope/principal mismatch",
            )

        if not candidate.receipt_verified or candidate.receipt_revoked:
            return ConditionalMergeResult(
                status="REJECTED_UNAUTHORIZED",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=None,
                reason="candidate lacks valid unrevoked verification receipt",
            )

        if candidate.candidate_tree_digest != candidate.verified_tree_digest:
            return ConditionalMergeResult(
                status="REJECTED_TREE_MISMATCH",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=None,
                reason="submitted tree digest does not match authorized verified tree",
            )

        # Idempotent lost-ACK replay for the exact same merge intent (AT-N02 + AT-N06).
        intent_fp = hashlib.sha256(
            b"forgeproof.merge-intent.v1\x00"
            + canonical_json(
                {
                    "grant_id": grant.grant_id,
                    "principal": principal,
                    "repo": self.repo,
                    "target_ref": self.target_ref,
                    "task_id": candidate.task_id,
                    "subject_digest": candidate.subject_digest,
                    "expected_prior_oid": candidate.expected_prior_oid,
                    "verified_tree_digest": candidate.verified_tree_digest,
                }
            )
        ).hexdigest()
        prior_commit = self._committed_ops.get(operation_key)
        if prior_commit is not None:
            prior_fp, prior_result = prior_commit
            if prior_fp != intent_fp:
                raise JournalConflictError(
                    f"conditional merge operation_key '{operation_key}' reused with mutated payload"
                )
            return prior_result

        # Exact predecessor CAS check (AT-N06, AT-X3, AT-M1).
        if candidate.expected_prior_oid != self.current_oid:
            req_id = hashlib.sha256(
                f"forgeproof.reverify.v1\0{self.current_oid}\0{candidate.candidate_tree_digest}".encode("utf-8")
            ).hexdigest()
            requirement = NewVerificationSubjectRequirement(
                task_id=candidate.task_id,
                new_base_oid=self.current_oid,
                previous_subject_digest=candidate.subject_digest,
                candidate_tree_digest=candidate.candidate_tree_digest,
                required_subject_id=req_id,
                reason="target predecessor advanced after verification; old receipts cannot produce ready state",
            )
            self.journal.append(
                "CONDITIONAL_MERGE_REJECTED_STALE",
                candidate.task_id,
                operation_key,
                {
                    "expected_prior_oid": candidate.expected_prior_oid,
                    "actual_current_oid": self.current_oid,
                    "required_subject_id": req_id,
                },
            )
            return ConditionalMergeResult(
                status="REJECTED_PREDECESSOR_ADVANCED",
                repo=self.repo,
                target_ref=self.target_ref,
                resulting_oid=self.current_oid,
                new_subject_requirement=requirement,
                reason="CAS failed: destination ref advanced; new verification subject required",
            )

        # Commit exact verified tree as new ref OID and journal the accepted merge.
        new_oid = hashlib.sha256(
            f"commit:{self.current_oid}:{candidate.verified_tree_digest}".encode("utf-8")
        ).hexdigest()[:40]
        self.journal.append(
            "CONDITIONAL_MERGE_COMMITTED",
            candidate.task_id,
            operation_key,
            {
                "repo": self.repo,
                "target_ref": self.target_ref,
                "prior_oid": self.current_oid,
                "new_oid": new_oid,
                "subject_digest": candidate.subject_digest,
                "verified_tree_digest": candidate.verified_tree_digest,
                "grant_id": grant.grant_id,
                "intent_fp": intent_fp,
            },
        )
        self.current_oid = new_oid
        result = ConditionalMergeResult(
            status="MERGED",
            repo=self.repo,
            target_ref=self.target_ref,
            resulting_oid=new_oid,
            new_subject_requirement=None,
            reason="CAS succeeded for authorized verified tree",
        )
        self._committed_ops[operation_key] = (intent_fp, result)
        return result
