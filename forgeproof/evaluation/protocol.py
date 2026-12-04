"""Frozen promotion/final protocol, journaled confirmation-set retirement, and small-sample claim guard (T090: AT-L3, AT-H4)."""
from __future__ import annotations

import contextlib
import math
import threading
from dataclasses import asdict, dataclass

from forgeproof.authority.journal import AuthorityJournal


class ProtocolViolationError(PermissionError):
    """Attempted reuse of retired confirmation set or unsupported global statistical claim."""


@dataclass(frozen=True)
class FrozenPromotionProtocol:
    protocol_id: str
    confirmation_set_id: str
    frozen_finalist_id: str
    min_families_for_global_claim: int
    min_useful_improvement: float


@dataclass(frozen=True)
class PromotionOutcome:
    protocol_id: str
    confirmation_set_id: str
    status: str  # "PROMOTED_GLOBAL" | "PROVISIONAL_SCOPED_ONLY" | "FAILED_FINAL_RETIRED" | "FAILED_FINAL"
    confirmation_set_retired: bool
    global_claim_allowed: bool
    reason: str


def _require_finite_float(value: object, name: str) -> float:
    if type(value) not in (int, float):
        raise ValueError(f"{name} must be a finite number")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"{name} must be finite")
    return out


class PromotionProtocolManager:
    """Enforces durable confirmation-set retirement across restarts and validates finite statistics before promotion."""

    def __init__(self, journal: AuthorityJournal | None = None) -> None:
        self.journal = journal
        self._retired_sets: set[str] = set()
        self._finals: dict[str, dict] = {}  # confirmation_set_id -> recorded single confirmation
        self._lock = threading.RLock()
        self._sync_from_journal()

    def _sync_from_journal(self) -> None:
        if self.journal is None:
            return
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.event_type == "CONFIRMATION_SET_RETIRED":
                self._retired_sets.add(entry.entity)
            elif entry.event_type == "CONFIRMATION_FINAL_RECORDED":
                self._finals.setdefault(entry.entity, entry.body)

    def _retire_set(self, confirmation_set_id: str, *, reason: str, protocol_id: str) -> None:
        self._retired_sets.add(confirmation_set_id)
        if self.journal is not None:
            with self.journal.sequenced():
                # Idempotent retirement per confirmation set; if already retired in journal, preserve first record.
                already = any(
                    e.event_type == "CONFIRMATION_SET_RETIRED" and e.entity == confirmation_set_id
                    for e in self.journal.read_entries()
                )
                if not already:
                    self.journal.append(
                        "CONFIRMATION_SET_RETIRED",
                        confirmation_set_id,
                        f"retire:{confirmation_set_id}",
                        {"protocol_id": protocol_id, "reason": reason},
                    )

    def is_retired(self, confirmation_set_id: str) -> bool:
        self._sync_from_journal()
        return confirmation_set_id in self._retired_sets

    def evaluate_final(
        self,
        protocol: FrozenPromotionProtocol,
        *,
        observed_family_count: int,
        observed_improvement: float,
        ci95_lower: float,
        informs_redesign_on_failure: bool = True,
        leakage_detected: bool = False,
    ) -> PromotionOutcome:
        # Validate protocol & statistical inputs strictly before making any promotion or retirement claim.
        if (
            type(protocol.protocol_id) is not str
            or not protocol.protocol_id
            or type(protocol.confirmation_set_id) is not str
            or not protocol.confirmation_set_id
            or type(protocol.frozen_finalist_id) is not str
            or not protocol.frozen_finalist_id
        ):
            raise ValueError("invalid protocol identifiers")
        if type(protocol.min_families_for_global_claim) is not int or protocol.min_families_for_global_claim < 1:
            raise ValueError("min_families_for_global_claim must be a positive integer")
        min_useful = _require_finite_float(protocol.min_useful_improvement, "min_useful_improvement")
        if min_useful < 0.0:
            raise ValueError("min_useful_improvement must be non-negative")
        if type(observed_family_count) is not int or observed_family_count < 0:
            raise ValueError("observed_family_count must be a non-negative integer")
        obs_imp = _require_finite_float(observed_improvement, "observed_improvement")
        ci_low = _require_finite_float(ci95_lower, "ci95_lower")
        if ci_low > obs_imp + 1e-12:
            raise ValueError("ci95_lower cannot exceed observed_improvement")
        if type(informs_redesign_on_failure) is not bool or type(leakage_detected) is not bool:
            raise ValueError("boolean flags required")

        seq = self.journal.sequenced() if self.journal is not None else contextlib.nullcontext()
        with self._lock, seq:
            return self._evaluate_locked(
                protocol,
                observed_family_count=observed_family_count,
                obs_imp=obs_imp,
                ci_low=ci_low,
                informs_redesign_on_failure=informs_redesign_on_failure,
                leakage_detected=leakage_detected,
            )

    def _evaluate_locked(
        self,
        protocol: FrozenPromotionProtocol,
        *,
        observed_family_count: int,
        obs_imp: float,
        ci_low: float,
        informs_redesign_on_failure: bool,
        leakage_detected: bool,
    ) -> PromotionOutcome:
        min_useful = float(protocol.min_useful_improvement)
        self._sync_from_journal()
        set_id = protocol.confirmation_set_id
        inputs = {
            "protocol_id": protocol.protocol_id,
            "frozen_finalist_id": protocol.frozen_finalist_id,
            "observed_family_count": observed_family_count,
            "observed_improvement": repr(obs_imp),  # journal bodies cannot hold floats
            "ci95_lower": repr(ci_low),
            "informs_redesign_on_failure": informs_redesign_on_failure,
        }
        recorded = self._finals.get(set_id)
        if recorded is not None:
            # A held-out confirmation is single-use: only an exact replay of the recorded look returns its outcome.
            if {k: recorded.get(k) for k in inputs} == inputs:
                return PromotionOutcome(**recorded["outcome"])
            raise ProtocolViolationError(
                f"confirmation set '{set_id}' already consumed by a different final; fresh confirmation data required"
            )
        if set_id in self._retired_sets:
            raise ProtocolViolationError(
                f"confirmation set '{set_id}' is retired; fresh confirmation data required"
            )
        if leakage_detected:
            self._retire_set(
                protocol.confirmation_set_id,
                reason="holdout_leakage_detected",
                protocol_id=protocol.protocol_id,
            )
            raise ProtocolViolationError(
                f"holdout leakage contaminated '{protocol.confirmation_set_id}'; blocked and retired"
            )

        outcome = self._decide(protocol, observed_family_count, obs_imp, ci_low, min_useful, informs_redesign_on_failure)
        self._record_final(set_id, inputs, outcome)
        return outcome

    def _decide(self, protocol, observed_family_count, obs_imp, ci_low, min_useful, informs_redesign_on_failure) -> PromotionOutcome:
        # Failed final: if it informs redesign, retire the confirmation set durably!
        if obs_imp < min_useful or ci_low <= 0.0:
            if informs_redesign_on_failure:
                self._retire_set(
                    protocol.confirmation_set_id,
                    reason="failed_final_informs_redesign",
                    protocol_id=protocol.protocol_id,
                )
            return PromotionOutcome(
                protocol_id=protocol.protocol_id,
                confirmation_set_id=protocol.confirmation_set_id,
                status="FAILED_FINAL_RETIRED" if informs_redesign_on_failure else "FAILED_FINAL",
                confirmation_set_retired=informs_redesign_on_failure,
                global_claim_allowed=False,
                reason="failed_minimum_useful_improvement_or_uncertainty_crossed_zero",
            )

        # Positive gross gain on small sample NEVER supports a global statistical claim!
        if observed_family_count < protocol.min_families_for_global_claim:
            return PromotionOutcome(
                protocol_id=protocol.protocol_id,
                confirmation_set_id=protocol.confirmation_set_id,
                status="PROVISIONAL_SCOPED_ONLY",
                confirmation_set_retired=False,
                global_claim_allowed=False,
                reason=(
                    f"small sample ({observed_family_count} < {protocol.min_families_for_global_claim} families): "
                    "only reviewed provisional scoped rollout allowed, never a global claim"
                ),
            )

        return PromotionOutcome(
            protocol_id=protocol.protocol_id,
            confirmation_set_id=protocol.confirmation_set_id,
            status="PROMOTED_GLOBAL",
            confirmation_set_retired=False,
            global_claim_allowed=True,
            reason="passed_frozen_confirmation_within_scope",
        )

    def _record_final(self, set_id: str, inputs: dict, outcome: PromotionOutcome) -> None:
        body = {**inputs, "outcome": asdict(outcome)}
        self._finals[set_id] = body
        if self.journal is not None:
            self.journal.append("CONFIRMATION_FINAL_RECORDED", set_id, f"final:{set_id}", body)
