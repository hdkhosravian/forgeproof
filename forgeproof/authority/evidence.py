"""Durable journaled evidence intake revision and triaged-through frontier (T044)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .journal import AuthorityJournal
from .projection import AuthorityProjection

VALID_KINDS = frozenset({"contradiction", "irrelevant", "new_requirement"})
VALID_DISPOSITIONS = frozenset(
    {
        "DUPLICATE_CLOSED",
        "IRRELEVANT_CLOSED",
        "CONTRADICTION_PENDING",
        "CONTRADICTION_CONFIRMED",
        "CONTRADICTION_REJECTED",
        "NEW_REQUIREMENT_PENDING",
        "NEW_REQUIREMENT_APPROVED",
    }
)


@dataclass(frozen=True)
class EvidenceFrontier:
    task: str
    evidence_revision: int
    triaged_through: int
    open_contradictions: tuple[str, ...]
    confirmed_contradictions: tuple[str, ...]
    plan_version: int

    @property
    def has_untriaged(self) -> bool:
        return self.evidence_revision != self.triaged_through

    @property
    def blocks_subject(self) -> bool:
        return self.has_untriaged or bool(self.open_contradictions) or bool(self.confirmed_contradictions)


class EvidenceLedger:
    """Commits durable evidence intake and triage dispositions to the authority journal."""

    def __init__(self, journal: AuthorityJournal, projection: AuthorityProjection):
        self.journal = journal
        self.projection = projection

    def intake(
        self,
        *,
        task: str,
        diagnostic_id: str,
        subject: str,
        criterion: str,
        kind: str,
        payload_digest: str,
        signer: str,
        operation_key: str,
    ) -> int:
        """Persist evidence intake to the authority journal BEFORE acknowledgement."""
        if kind not in VALID_KINDS:
            raise ValueError(f"unsupported evidence kind: {kind}")
        if any(type(v) is not str or not v for v in (task, diagnostic_id, subject, criterion, payload_digest, signer, operation_key)):
            raise ValueError("invalid evidence intake arguments")
        with self.journal.sequenced():
            entry = self.journal.append(
                "EVIDENCE_INTAKE",
                task,
                operation_key,
                {
                    "diagnostic_id": diagnostic_id,
                    "subject": subject,
                    "criterion": criterion,
                    "kind": kind,
                    "payload_digest": payload_digest,
                    "signer": signer,
                },
                payload_digests=(payload_digest,),
            )
            self.projection.replay()
            row = self.projection.conn.execute(
                "SELECT revision FROM auth_evidence_state WHERE task=?", (task,)
            ).fetchone()
            return int(row[0]) if row else entry.sequence

    def triage(
        self,
        *,
        task: str,
        diagnostic_id: str,
        disposition: str,
        reason: str,
        operation_key: str,
        amended_plan: dict[str, Any] | None = None,
    ) -> EvidenceFrontier:
        """Record typed triage disposition and atomically advance amended plan version when approved."""
        if disposition not in VALID_DISPOSITIONS:
            raise ValueError(f"unsupported disposition: {disposition}")
        if any(type(v) is not str or not v for v in (task, diagnostic_id, reason, operation_key)):
            raise ValueError("invalid triage arguments")

        with self.journal.sequenced():
            self.projection.replay()
            row = self.projection.conn.execute(
                "SELECT subject, kind FROM auth_diagnostics WHERE task=? AND diagnostic_id=?",
                (task, diagnostic_id),
            ).fetchone()
            if row is None:
                raise LookupError(f"unknown diagnostic '{diagnostic_id}'")
            subject = row[0]

            body: dict[str, Any] = {
                "diagnostic_id": diagnostic_id,
                "disposition": disposition,
                "reason": reason,
            }
            if disposition == "NEW_REQUIREMENT_APPROVED":
                if type(amended_plan) is not dict or "plan_version" not in amended_plan:
                    raise ValueError("NEW_REQUIREMENT_APPROVED requires amended_plan with plan_version")
                new_plan_ver = amended_plan["plan_version"]
                if type(new_plan_ver) is not int or new_plan_ver <= 0:
                    raise ValueError("amended_plan.plan_version must be a positive integer")
                contract = self.projection.get_contract(task)
                current_plan_ver = int(contract["plan_version"]) if contract is not None else 0
                if new_plan_ver <= current_plan_ver:
                    raise ValueError(
                        f"amended_plan.plan_version ({new_plan_ver}) must exceed current plan_version ({current_plan_ver})"
                    )
                if "contract_version" in amended_plan:
                    cv = amended_plan["contract_version"]
                    if type(cv) is not int or cv <= 0:
                        raise ValueError("amended_plan.contract_version must be a positive integer")
                if "scope" in amended_plan and not isinstance(amended_plan["scope"], (list, dict)):
                    raise ValueError("amended_plan.scope must be a list or object")
                if "criteria" in amended_plan and not isinstance(amended_plan["criteria"], (list, dict)):
                    raise ValueError("amended_plan.criteria must be a list or object")
                body["amended_plan"] = dict(amended_plan)

            self.journal.append(
                "EVIDENCE_TRIAGED",
                task,
                operation_key,
                body,
            )
            self.projection.replay()
            return self.frontier(task, subject)

    def frontier(self, task: str, subject: str) -> EvidenceFrontier:
        """Return live replayed evidence frontier and blocking contradictions for a subject."""
        self.projection.replay()
        state = self.projection.conn.execute(
            "SELECT revision, triaged_through FROM auth_evidence_state WHERE task=?",
            (task,),
        ).fetchone()
        rev, triaged = (int(state[0]), int(state[1])) if state else (0, 0)
        rows = self.projection.conn.execute(
            """SELECT diagnostic_id, disposition FROM auth_diagnostics
               WHERE task=? AND subject=? ORDER BY intake_rev""",
            (task, subject),
        ).fetchall()
        open_c = tuple(
            did for did, disp in rows if disp in ("PENDING_TRIAGE", "CONTRADICTION_PENDING")
        )
        conf_c = tuple(did for did, disp in rows if disp == "CONTRADICTION_CONFIRMED")
        contract = self.projection.get_contract(task)
        plan_ver = int(contract["plan_version"]) if contract else 1
        return EvidenceFrontier(
            task=task,
            evidence_revision=rev,
            triaged_through=triaged,
            open_contradictions=open_c,
            confirmed_contradictions=conf_c,
            plan_version=plan_ver,
        )
