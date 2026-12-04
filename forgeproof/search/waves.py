"""Pre-admission novelty/discriminator deduplication and journaled wave budget reservation (T075: AT-R02)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.core.canonical import canonical_json

_UUID_NOISE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
# Unbounded length so SHA-512/longer digests are normalized too; 0x literals need >=4 digits to stay meaningful.
_HEX_NOISE = re.compile(r"\b(?:0x[0-9a-f]{4,}|[0-9a-f]{8,})\b", re.IGNORECASE)
_WS = re.compile(r"\s+")


def canonical_failure_discriminator(criterion: str, error_class: str, failure_location: str, normalized_trace: str) -> str:
    """Produce a stable semantic failure discriminator independent of renamed hypotheses or volatile hashes."""
    cleaned = _UUID_NOISE.sub("<HEX>", normalized_trace.strip().lower())
    cleaned = _HEX_NOISE.sub("<HEX>", cleaned)
    cleaned = _WS.sub(" ", cleaned)
    material = {
        "criterion": criterion.strip(),
        "error_class": error_class.strip(),
        "failure_location": failure_location.strip(),
        "trace": cleaned,
    }
    return hashlib.sha256(b"forgeproof.discriminator.v2\x00" + canonical_json(material)).hexdigest()


@dataclass(frozen=True)
class WaveAdmission:
    wave_id: str
    admitted: bool
    novelty_credit: int
    discriminator: str
    reservation_key: str | None
    reason: str


class WaveAdmissionController:
    """Commits novelty/discriminator and PREPARE budget reservation BEFORE wave admission."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        reservations: ReservationLedger,
    ):
        self.journal = journal
        self.projection = projection
        self.reservations = reservations

    def _seen_discriminators(self, task: str) -> set[str]:
        self.journal.verify_continuity()
        seen: set[str] = set()
        for entry in self.journal.read_entries():
            if entry.event_type == "WAVE_DISCRIMINATOR_RECORDED" and entry.entity == task:
                seen.add(entry.body["discriminator"])
        return seen

    def admit_wave(
        self,
        *,
        task: str,
        wave_id: str,
        epoch_id: str,
        incarnation: int,
        budget_pool: str,
        budget_amount: int,
        hypothesis_label: str,
        criterion: str,
        error_class: str,
        failure_location: str,
        failure_trace: str,
        operation_key: str,
    ) -> WaveAdmission:
        """Reserve budget and score novelty; idempotent on exact operation_key retry; identical failure across rename/hash/restart gets 0 novelty."""
        disc = canonical_failure_discriminator(criterion, error_class, failure_location, failure_trace)
        with self.journal.sequenced():
            self.journal.verify_continuity()
            entries = self.journal.read_entries()
            # 1) Check exact operation_key idempotency FIRST so lost-ACK retries return the original admission!
            for entry in entries:
                if entry.operation_key == operation_key:
                    if (
                        entry.event_type != "WAVE_DISCRIMINATOR_RECORDED"
                        or entry.entity != task
                        or entry.body.get("wave_id") != wave_id
                        or entry.body.get("discriminator") != disc
                        or entry.body.get("hypothesis_label") != hypothesis_label
                    ):
                        raise JournalConflictError(f"wave operation_key '{operation_key}' reused with mutated payload")
                    return WaveAdmission(
                        wave_id=wave_id,
                        admitted=True,
                        novelty_credit=1,
                        discriminator=disc,
                        reservation_key=str(entry.body["reservation_key"]),
                        reason="admitted_novel",
                    )

            # 2) Check semantic discriminator novelty across all prior waves for this task.
            seen = {
                entry.body["discriminator"]
                for entry in entries
                if entry.event_type == "WAVE_DISCRIMINATOR_RECORDED" and entry.entity == task
            }
            if disc in seen:
                return WaveAdmission(
                    wave_id=wave_id,
                    admitted=False,
                    novelty_credit=0,
                    discriminator=disc,
                    reservation_key=None,
                    reason="duplicate failure discriminator; zero novelty credit",
                )

            try:
                res = self.reservations.prepare(
                    effect_key=f"wave:{task}:{wave_id}",
                    task=task,
                    epoch_id=epoch_id,
                    incarnation=incarnation,
                    budget_pool=budget_pool,
                    amount=budget_amount,
                    destination="search-wave",
                    payload={"wave_id": wave_id, "discriminator": disc, "hypothesis": hypothesis_label},
                )
            except CapacityExceededError as exc:
                # Finite budget exhausted: hold with a reason; nothing is journaled so no novelty is consumed.
                return WaveAdmission(wave_id, False, 0, disc, None, f"budget_exhausted: {exc}")
            self.journal.append(
                "WAVE_DISCRIMINATOR_RECORDED",
                task,
                operation_key,
                {
                    "wave_id": wave_id,
                    "discriminator": disc,
                    "hypothesis_label": hypothesis_label,
                    "reservation_key": res.effect_key,
                },
                incarnation=incarnation,
            )
            self.projection.replay()
            return WaveAdmission(
                wave_id=wave_id,
                admitted=True,
                novelty_credit=1,
                discriminator=disc,
                reservation_key=res.effect_key,
                reason="admitted_novel",
            )
