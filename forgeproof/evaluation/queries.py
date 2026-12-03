"""Journaled evaluation query admission across campaigns and custody-scoped output access (T089: AT-R09, AT-F02)."""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Any

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.core.canonical import canonical_json


class QueryBudgetExhaustedError(RuntimeError):
    """Holdout query allowance is exhausted across campaigns."""


class CustodyOutputDeniedError(PermissionError):
    """Caller lacks authenticated custodian authority to view sealed evaluation logs/output."""


@dataclass(frozen=True)
class AdmittedQuery:
    query_id: str
    holdout_id: str
    campaign_id: str
    variant_fingerprint: str
    slot_number: int
    output: dict[str, Any]


class EvaluationQueryCustodian:
    """Charges holdout queries in the authority journal BEFORE exposing outputs and protects output custody."""

    def __init__(
        self,
        journal: AuthorityJournal,
        *,
        holdout_limits: dict[str, int],
        authorized_custodians: frozenset[str],
    ):
        self.journal = journal
        self.holdout_limits = dict(holdout_limits)
        self.authorized_custodians = frozenset(authorized_custodians)
        self._lock = threading.Lock()
        self._outputs: dict[str, dict[str, Any]] = {}

    def queries_used(self, holdout_id: str) -> int:
        self.journal.verify_continuity()
        return sum(
            1
            for e in self.journal.read_entries()
            if e.event_type == "HOLDOUT_QUERY_CHARGED" and e.entity == holdout_id
        )

    def admit_query(
        self,
        *,
        holdout_id: str,
        campaign_id: str,
        variant_label: str,
        contender_spec: dict[str, Any],
        operation_key: str,
        evaluate_fn,
        caller: str | None = None,
        sealed_final: bool = False,
    ) -> AdmittedQuery:
        """Atomically charge one logical slot in the journal before running evaluation."""
        if holdout_id not in self.holdout_limits:
            raise ValueError(f"unknown holdout '{holdout_id}'")
        variant_fp = hashlib.sha256(
            b"forgeproof.variant.v1\x00" + canonical_json(contender_spec)
        ).hexdigest()

        with self._lock:
            self.journal.verify_continuity()
            existing_entry = None
            for e in self.journal.read_entries():
                if (
                    e.event_type == "HOLDOUT_QUERY_CHARGED"
                    and e.entity == holdout_id
                    and e.operation_key == operation_key
                ):
                    existing_entry = e
                    break

            if existing_entry is not None:
                slot = int(existing_entry.body["slot"])
                query_id = str(existing_entry.body["query_id"])
                # Re-validate identical intent (mutated replay raises JournalConflictError).
                self.journal.append(
                    "HOLDOUT_QUERY_CHARGED",
                    holdout_id,
                    operation_key,
                    {
                        "query_id": query_id,
                        "campaign_id": campaign_id,
                        "variant_label": variant_label,
                        "variant_fingerprint": variant_fp,
                        "slot": slot,
                    },
                )
                if query_id in self._outputs:
                    output = dict(self._outputs[query_id])
                    exposed_output = (
                        dict(output)
                        if (not sealed_final or (caller is not None and caller in self.authorized_custodians))
                        else {"status": "SEALED_CUSTODY_ONLY", "query_id": query_id}
                    )
                    return AdmittedQuery(query_id, holdout_id, campaign_id, variant_fp, slot, exposed_output)
            else:
                used = self.queries_used(holdout_id)
                if used >= self.holdout_limits[holdout_id]:
                    raise QueryBudgetExhaustedError(
                        f"holdout '{holdout_id}' query cap {self.holdout_limits[holdout_id]} exhausted"
                    )
                slot = used + 1
                query_id = f"{holdout_id}:q{slot}:{campaign_id}"
                self.journal.append(
                    "HOLDOUT_QUERY_CHARGED",
                    holdout_id,
                    operation_key,
                    {
                        "query_id": query_id,
                        "campaign_id": campaign_id,
                        "variant_label": variant_label,
                        "variant_fingerprint": variant_fp,
                        "slot": slot,
                    },
                )

        output = evaluate_fn(contender_spec)
        self._outputs[query_id] = dict(output)
        exposed_output = (
            dict(output)
            if (not sealed_final or (caller is not None and caller in self.authorized_custodians))
            else {"status": "SEALED_CUSTODY_ONLY", "query_id": query_id}
        )
        return AdmittedQuery(query_id, holdout_id, campaign_id, variant_fp, slot, exposed_output)

    def read_output(self, query_id: str, *, caller: str) -> dict[str, Any]:
        if caller not in self.authorized_custodians:
            raise CustodyOutputDeniedError(f"caller '{caller}' denied access to sealed output '{query_id}'")
        if query_id not in self._outputs:
            raise LookupError(f"unknown query '{query_id}'")
        return dict(self._outputs[query_id])
