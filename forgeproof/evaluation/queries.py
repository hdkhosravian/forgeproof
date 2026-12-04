"""Journaled evaluation query admission across campaigns and custody-scoped output access (T089: AT-R09, AT-F02)."""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Any

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.core.canonical import canonical_json

VALID_CUSTODY_CLASSES = frozenset({"dev", "restricted_promotion", "sealed_final"})
_CUSTODY_STRICTNESS = {"dev": 0, "restricted_promotion": 1, "sealed_final": 2}


class QueryBudgetExhaustedError(RuntimeError):
    """Holdout query allowance is exhausted across campaigns."""


class CustodyOutputDeniedError(PermissionError):
    """Caller lacks authenticated custodian authority to view sealed evaluation logs/output."""


class QueryReconciliationRequiredError(RuntimeError):
    """A charged holdout query was interrupted before its result was durably stored and requires reconciliation."""


@dataclass(frozen=True)
class AdmittedQuery:
    query_id: str
    holdout_id: str
    campaign_id: str
    variant_fingerprint: str
    slot_number: int
    output: dict[str, Any]
    custody_class: str = "restricted_promotion"


class EvaluationQueryCustodian:
    """Charges holdout queries in the authority journal BEFORE exposing outputs and persists sealed results durably."""

    def __init__(
        self,
        journal: AuthorityJournal,
        *,
        holdout_limits: dict[str, int],
        authorized_custodians: frozenset[str],
        holdout_custody: dict[str, str] | None = None,
    ):
        self.journal = journal
        self.holdout_limits = dict(holdout_limits)
        # A holdout's custody class is bound by the custodian, so a caller cannot ask for a weaker one.
        self.holdout_custody = dict(holdout_custody or {})
        if any(h not in self.holdout_limits or c not in VALID_CUSTODY_CLASSES for h, c in self.holdout_custody.items()):
            raise ValueError("holdout_custody must name known holdouts with valid custody classes")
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

    def _find_charge(self, holdout_id: str, operation_key: str):
        for e in self.journal.read_entries():
            if (
                e.event_type == "HOLDOUT_QUERY_CHARGED"
                and e.entity == holdout_id
                and e.operation_key == operation_key
            ):
                return e
        return None

    def _find_charge_by_query_id(self, query_id: str):
        for e in self.journal.read_entries():
            if e.event_type == "HOLDOUT_QUERY_CHARGED" and e.body.get("query_id") == query_id:
                return e
        return None

    def _find_completion(self, query_id: str):
        for e in self.journal.read_entries():
            if e.event_type == "HOLDOUT_QUERY_COMPLETED" and e.body.get("query_id") == query_id:
                return e
        return None

    def _load_persisted_output(self, query_id: str) -> dict[str, Any] | None:
        if query_id in self._outputs:
            return dict(self._outputs[query_id])
        comp = self._find_completion(query_id)
        if comp is None:
            return None
        digest = str(comp.body["output_blob_digest"])
        raw = self.journal.blob_store.read(digest)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("corrupt persisted query output")
        self._outputs[query_id] = dict(parsed)
        return dict(parsed)

    def _persist_completion(
        self,
        *,
        holdout_id: str,
        query_id: str,
        charge_operation_key: str,
        custody_class: str,
        sealed_final: bool,
        output: dict[str, Any],
        reconciled_by: str | None = None,
    ) -> str:
        raw = json.dumps(output, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = self.journal.blob_store.seal(self.journal.blob_store.stage(raw))
        body: dict[str, Any] = {
            "query_id": query_id,
            "charge_operation_key": charge_operation_key,
            "custody_class": custody_class,
            "sealed_final": bool(sealed_final),
            "output_blob_digest": digest,
        }
        if reconciled_by is not None:
            body["reconciled_by"] = reconciled_by
        self.journal.append(
            "HOLDOUT_QUERY_COMPLETED",
            holdout_id,
            f"{charge_operation_key}:completed",
            body,
            payload_digests=(digest,),
        )
        self._outputs[query_id] = dict(output)
        return digest

    def _apply_custody_policy(
        self,
        *,
        query_id: str,
        output: dict[str, Any],
        sealed_final: bool,
        custody_class: str,
        caller: str | None,
    ) -> dict[str, Any]:
        is_sealed = sealed_final or custody_class == "sealed_final"
        if not is_sealed or (caller is not None and caller in self.authorized_custodians):
            return dict(output)
        return {"status": "SEALED_CUSTODY_ONLY", "query_id": query_id, "custody_class": custody_class}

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
        custody_class: str | None = None,
    ) -> AdmittedQuery:
        """Atomically charge one logical slot in the journal before running evaluation and persist result durably."""
        if holdout_id not in self.holdout_limits:
            raise ValueError(f"unknown holdout '{holdout_id}'")
        if type(sealed_final) is not bool:
            raise ValueError("sealed_final must be bool")
        effective_custody = custody_class if custody_class is not None else (
            "sealed_final" if sealed_final else "restricted_promotion"
        )
        if effective_custody not in VALID_CUSTODY_CLASSES:
            raise ValueError(f"invalid custody_class '{effective_custody}'")
        bound = self.holdout_custody.get(holdout_id)
        if bound is not None and _CUSTODY_STRICTNESS[bound] > _CUSTODY_STRICTNESS[effective_custody]:
            effective_custody = bound
        if effective_custody == "sealed_final" and not sealed_final:
            sealed_final = True

        variant_fp = hashlib.sha256(
            b"forgeproof.variant.v1\x00" + canonical_json(contender_spec)
        ).hexdigest()

        with self._lock:
            with self.journal.sequenced():
                self.journal.verify_continuity()
                existing_entry = self._find_charge(holdout_id, operation_key)

                if existing_entry is not None:
                    slot = int(existing_entry.body["slot"])
                    query_id = str(existing_entry.body["query_id"])
                    charged_custody = str(existing_entry.body.get("custody_class", effective_custody))
                    charged_sealed = bool(existing_entry.body.get("sealed_final", sealed_final))
                    if charged_custody != effective_custody or charged_sealed != sealed_final:
                        raise JournalConflictError(
                            f"operation_key '{operation_key}' replayed with mutated custody policy"
                        )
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
                            "custody_class": charged_custody,
                            "sealed_final": charged_sealed,
                        },
                    )
                    persisted = self._load_persisted_output(query_id)
                    if persisted is not None:
                        exposed_output = self._apply_custody_policy(
                            query_id=query_id,
                            output=persisted,
                            sealed_final=charged_sealed,
                            custody_class=charged_custody,
                            caller=caller,
                        )
                        return AdmittedQuery(
                            query_id,
                            holdout_id,
                            campaign_id,
                            variant_fp,
                            slot,
                            exposed_output,
                            custody_class=charged_custody,
                        )
                    # Charged slot exists without a durable completion -> hold for explicit reconciliation!
                    raise QueryReconciliationRequiredError(
                        f"query '{query_id}' was charged under operation_key '{operation_key}' without a recorded "
                        "completion; refusing to re-execute evaluator without explicit reconciliation"
                    )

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
                        "custody_class": effective_custody,
                        "sealed_final": sealed_final,
                    },
                )

        # Evaluate outside the sequencer lock; if interrupted/failed here, slot remains charged & awaits reconciliation.
        output = evaluate_fn(contender_spec)
        if not isinstance(output, dict):
            raise ValueError("evaluate_fn must return a dict")
        with self._lock:
            with self.journal.sequenced():
                self._persist_completion(
                    holdout_id=holdout_id,
                    query_id=query_id,
                    charge_operation_key=operation_key,
                    custody_class=effective_custody,
                    sealed_final=sealed_final,
                    output=dict(output),
                )
        exposed_output = self._apply_custody_policy(
            query_id=query_id,
            output=output,
            sealed_final=sealed_final,
            custody_class=effective_custody,
            caller=caller,
        )
        return AdmittedQuery(
            query_id,
            holdout_id,
            campaign_id,
            variant_fp,
            slot,
            exposed_output,
            custody_class=effective_custody,
        )

    def reconcile_interrupted_query(
        self,
        query_id: str,
        *,
        reconciled_output: dict[str, Any],
        custodian: str,
    ) -> AdmittedQuery:
        """Explicit custodian-authenticated reconciliation for a query interrupted after charge."""
        if custodian not in self.authorized_custodians:
            raise CustodyOutputDeniedError(f"caller '{custodian}' lacks authority to reconcile '{query_id}'")
        if not isinstance(reconciled_output, dict):
            raise ValueError("reconciled_output must be a dict")
        with self._lock:
            with self.journal.sequenced():
                self.journal.verify_continuity()
                charge = self._find_charge_by_query_id(query_id)
                if charge is None:
                    raise LookupError(f"unknown charged query '{query_id}'")
                existing = self._load_persisted_output(query_id)
                if existing is not None:
                    return AdmittedQuery(
                        query_id=query_id,
                        holdout_id=charge.entity,
                        campaign_id=str(charge.body["campaign_id"]),
                        variant_fingerprint=str(charge.body["variant_fingerprint"]),
                        slot_number=int(charge.body["slot"]),
                        output=dict(existing),
                        custody_class=str(charge.body.get("custody_class", "restricted_promotion")),
                    )
                custody_class = str(charge.body.get("custody_class", "restricted_promotion"))
                sealed_final = bool(charge.body.get("sealed_final", custody_class == "sealed_final"))
                self._persist_completion(
                    holdout_id=charge.entity,
                    query_id=query_id,
                    charge_operation_key=charge.operation_key,
                    custody_class=custody_class,
                    sealed_final=sealed_final,
                    output=dict(reconciled_output),
                    reconciled_by=custodian,
                )
                return AdmittedQuery(
                    query_id=query_id,
                    holdout_id=charge.entity,
                    campaign_id=str(charge.body["campaign_id"]),
                    variant_fingerprint=str(charge.body["variant_fingerprint"]),
                    slot_number=int(charge.body["slot"]),
                    output=dict(reconciled_output),
                    custody_class=custody_class,
                )

    def read_output(self, query_id: str, *, caller: str) -> dict[str, Any]:
        if caller not in self.authorized_custodians:
            raise CustodyOutputDeniedError(f"caller '{caller}' denied access to sealed output '{query_id}'")
        with self._lock:
            self.journal.verify_continuity()
            persisted = self._load_persisted_output(query_id)
            if persisted is None:
                if self._find_charge_by_query_id(query_id) is not None:
                    raise QueryReconciliationRequiredError(
                        f"query '{query_id}' is charged but has no completed output; reconciliation required"
                    )
                raise LookupError(f"unknown query '{query_id}'")
            return dict(persisted)
