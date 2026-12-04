"""Mandatory engineering rules mapped to scoped obligations and independent compliance observations (T104: AT-S4)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.core.canonical import canonical_json

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class RuleObligationError(PermissionError):
    """Unauthorized removal of mandatory rule obligation or invalid rule declaration/observation."""


@dataclass(frozen=True)
class MandatoryRule:
    rule_id: str
    scope: str
    obligation_key: str
    polarity: str  # "require" | "forbid"
    description: str
    signer_id: str

    def __post_init__(self) -> None:
        if not self.rule_id or not self.scope or not self.obligation_key or not self.signer_id:
            raise ValueError("mandatory rule fields must be non-empty")
        if self.polarity not in ("require", "forbid"):
            raise ValueError("polarity must be 'require' or 'forbid'")

    def digest(self) -> str:
        raw = canonical_json(
            {
                "rule_id": self.rule_id,
                "scope": self.scope,
                "obligation_key": self.obligation_key,
                "polarity": self.polarity,
                "description": self.description,
                "signer_id": self.signer_id,
            }
        )
        return hashlib.sha256(b"forgeproof.rule.v1\x00" + raw).hexdigest()


@dataclass(frozen=True)
class RoutineRefactorGrant:
    grant_id: str
    scope: str
    approved_by: str
    allowed_t2_test_adjustments: tuple[str, ...]
    contract_unchanged: bool = True


@dataclass(frozen=True)
class CompiledObligations:
    status: str  # "ACTIVE" | "CLARIFICATION_HOLD"
    scope: str
    obligations: dict[str, str]  # obligation_key -> polarity
    rule_ids: tuple[str, ...]
    conflicts: tuple[tuple[str, str, str], ...]  # (obligation_key, rule_a, rule_b)
    refactor_grant_id: str | None = None


@dataclass(frozen=True)
class ComplianceObservation:
    observation_id: str
    scope: str
    subject_digest: str
    obligation_key: str
    observer_id: str
    satisfied: bool
    deleted_mandatory_assertion: bool
    recorded_seq: int


class RuleObligationRegistry:
    """Journal-backed mandatory engineering rule registry preserving obligations across restarts (AT-S4)."""

    def __init__(
        self,
        journal: AuthorityJournal,
        *,
        authorized_observers: frozenset[str] | None = None,
    ):
        self.journal = journal
        self.authorized_observers = frozenset(authorized_observers) if authorized_observers is not None else None

    def register_rule(self, rule: MandatoryRule, *, operation_key: str) -> int:
        entry = self.journal.append(
            "MANDATORY_RULE_REGISTERED",
            rule.scope,
            operation_key,
            {
                "rule_id": rule.rule_id,
                "scope": rule.scope,
                "obligation_key": rule.obligation_key,
                "polarity": rule.polarity,
                "description": rule.description,
                "signer_id": rule.signer_id,
                "rule_digest": rule.digest(),
            },
        )
        return entry.sequence

    def record_refactor_grant(self, grant: RoutineRefactorGrant, *, operation_key: str) -> int:
        if not grant.approved_by or not grant.contract_unchanged:
            raise RuleObligationError("routine refactor grant requires owner approval and unchanged public contract")
        entry = self.journal.append(
            "ROUTINE_REFACTOR_GRANTED",
            grant.scope,
            operation_key,
            {
                "grant_id": grant.grant_id,
                "scope": grant.scope,
                "approved_by": grant.approved_by,
                "allowed_t2_test_adjustments": list(grant.allowed_t2_test_adjustments),
                "contract_unchanged": grant.contract_unchanged,
            },
        )
        return entry.sequence

    def active_rules(self, scope: str) -> tuple[MandatoryRule, ...]:
        """Reconstruct active rules from journal so obligations survive restart identically."""
        self.journal.verify_continuity()
        rules: list[MandatoryRule] = []
        for entry in self.journal.read_entries():
            if entry.event_type == "MANDATORY_RULE_REGISTERED" and entry.body["scope"] == scope:
                p = entry.body
                rules.append(
                    MandatoryRule(
                        rule_id=p["rule_id"],
                        scope=p["scope"],
                        obligation_key=p["obligation_key"],
                        polarity=p["polarity"],
                        description=p["description"],
                        signer_id=p["signer_id"],
                    )
                )
        return tuple(rules)

    def active_refactor_grant(self, scope: str) -> RoutineRefactorGrant | None:
        self.journal.verify_continuity()
        latest: RoutineRefactorGrant | None = None
        for entry in self.journal.read_entries():
            if entry.event_type == "ROUTINE_REFACTOR_GRANTED" and entry.body["scope"] == scope:
                p = entry.body
                latest = RoutineRefactorGrant(
                    grant_id=p["grant_id"],
                    scope=p["scope"],
                    approved_by=p["approved_by"],
                    allowed_t2_test_adjustments=tuple(p["allowed_t2_test_adjustments"]),
                    contract_unchanged=bool(p["contract_unchanged"]),
                )
        return latest

    def compile_obligations(self, scope: str) -> CompiledObligations:
        """Map active mandatory rules to scoped obligations, holding on conflicting mandatory behavior."""
        rules = self.active_rules(scope)
        grant = self.active_refactor_grant(scope)
        obligations: dict[str, str] = {}
        by_key_rule: dict[str, str] = {}
        conflicts: list[tuple[str, str, str]] = []

        for r in rules:
            prev_polarity = obligations.get(r.obligation_key)
            if prev_polarity is not None and prev_polarity != r.polarity:
                conflicts.append((r.obligation_key, by_key_rule[r.obligation_key], r.rule_id))
            else:
                obligations[r.obligation_key] = r.polarity
                by_key_rule[r.obligation_key] = r.rule_id

        if conflicts:
            return CompiledObligations(
                status="CLARIFICATION_HOLD",
                scope=scope,
                obligations=obligations,
                rule_ids=tuple(r.rule_id for r in rules),
                conflicts=tuple(conflicts),
                refactor_grant_id=grant.grant_id if grant else None,
            )

        return CompiledObligations(
            status="ACTIVE",
            scope=scope,
            obligations=obligations,
            rule_ids=tuple(r.rule_id for r in rules),
            conflicts=(),
            refactor_grant_id=grant.grant_id if grant else None,
        )

    def compliance_status(self, *, scope: str, subject_digest: str) -> dict[str, str]:
        """Latest independent observation per compiled obligation: SATISFIED, VIOLATED or UNOBSERVED (restart-safe)."""
        compiled = self.compile_obligations(scope)
        if compiled.status != "ACTIVE":
            raise RuleObligationError(f"scope '{scope}' is in {compiled.status}; resolve conflicts {compiled.conflicts}")
        status = {key: "UNOBSERVED" for key in compiled.obligations}
        for entry in self.journal.read_entries():
            b = entry.body
            if (
                entry.event_type == "RULE_COMPLIANCE_OBSERVED"
                and b["scope"] == scope
                and b["subject_digest"] == subject_digest
                and b["obligation_key"] in status
            ):
                status[b["obligation_key"]] = "SATISFIED" if b["satisfied"] is True else "VIOLATED"
        return status

    def record_compliance_observation(
        self,
        *,
        observation_id: str,
        scope: str,
        subject_digest: str,
        obligation_key: str,
        observer_id: str,
        candidate_id: str,
        satisfied: bool,
        deleted_mandatory_assertion: bool = False,
        operation_key: str,
    ) -> ComplianceObservation:
        """Record an independent typed compliance observation bound to an authorized observer and compiled obligation."""
        if type(observer_id) is not str or not observer_id or observer_id == candidate_id:
            raise RuleObligationError("independent non-empty observer required to certify rule compliance")
        if self.authorized_observers is not None and observer_id not in self.authorized_observers:
            raise RuleObligationError(f"observer '{observer_id}' is not an authorized compliance observer")
        if type(satisfied) is not bool:
            raise ValueError("satisfied must be an explicit bool (no truthy coercion)")
        if type(deleted_mandatory_assertion) is not bool:
            raise ValueError("deleted_mandatory_assertion must be an explicit bool")
        if type(subject_digest) is not str or not _HEX64.fullmatch(subject_digest):
            raise ValueError("subject_digest must be a 64-char hex SHA-256 digest")

        compiled = self.compile_obligations(scope)
        if compiled.status != "ACTIVE":
            raise RuleObligationError(
                f"cannot record compliance for scope '{scope}' in status '{compiled.status}'"
            )
        if obligation_key not in compiled.obligations:
            raise RuleObligationError(
                f"obligation_key '{obligation_key}' is not a compiled active obligation for scope '{scope}'"
            )

        effective_satisfied = False if deleted_mandatory_assertion else satisfied
        entry = self.journal.append(
            "RULE_COMPLIANCE_OBSERVED",
            scope,
            operation_key,
            {
                "observation_id": observation_id,
                "scope": scope,
                "subject_digest": subject_digest,
                "obligation_key": obligation_key,
                "observer_id": observer_id,
                "satisfied": effective_satisfied,
                "deleted_mandatory_assertion": deleted_mandatory_assertion,
            },
        )
        return ComplianceObservation(
            observation_id=observation_id,
            scope=scope,
            subject_digest=subject_digest,
            obligation_key=obligation_key,
            observer_id=observer_id,
            satisfied=effective_satisfied,
            deleted_mandatory_assertion=deleted_mandatory_assertion,
            recorded_seq=entry.sequence,
        )
