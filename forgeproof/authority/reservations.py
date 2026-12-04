"""Journaled PREPARE reservation, finite capacity checks, and stable effect fingerprints (T048)."""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Any

from forgeproof.core.canonical import canonical_json
from .journal import AuthorityJournal, JournalConflictError
from .leases import LeaseExpiredError, LeaseManager
from .projection import AuthorityProjection, FenceViolationError


class CapacityExceededError(RuntimeError):
    """Budget or slot capacity is exhausted for the requested reservation pool."""


@dataclass(frozen=True)
class PreparedReservation:
    effect_key: str
    task: str
    epoch_id: str
    incarnation: int
    budget_pool: str
    amount: int
    fingerprint: str
    dependency_class: str
    prepared_seq: int
    state: str


def effect_fingerprint(destination: str, payload: dict[str, Any]) -> str:
    """Compute a stable canonical fingerprint for an external side effect."""
    if type(destination) is not str or not destination or type(payload) is not dict:
        raise ValueError("invalid effect fingerprint inputs")
    return hashlib.sha256(
        b"forgeproof.effect.v1\x00" + canonical_json({"destination": destination, "payload": payload})
    ).hexdigest()


class ReservationLedger:
    """Enforces bounded PREPARE reservations in the authority journal prior to dispatch."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        *,
        pool_limits: dict[str, int] | None = None,
        inventory=None,
        leases: LeaseManager | None = None,
    ):
        """``pool_limits`` is journaled on first use and may never be loosened or changed afterwards.

        With ``leases`` every PREPARE must present a live lease and respects its suspend-aware clock.
        """
        self.inventory = inventory  # optional StorageInventory: no new exposure for a frozen dependent graph
        self.leases = leases
        pool_limits = {} if pool_limits is None else pool_limits
        if type(pool_limits) is not dict or any(
            type(k) is not str or not k or type(v) is not int or v < 0
            for k, v in pool_limits.items()
        ):
            raise ValueError("invalid pool_limits")
        self.journal = journal
        self.projection = projection
        self.pool_limits = dict(pool_limits)
        self._lock = threading.Lock()

    def _limit(self, budget_pool: str, *, journal_it: bool) -> int:
        """Journaled limit for a pool; the configured one is journaled (under the sequencer) when first seen."""
        self.projection.replay()
        journaled = self.projection.pool_limit(budget_pool)
        configured = self.pool_limits.get(budget_pool)
        if journaled is not None:
            if configured is not None and configured != journaled:
                raise ValueError(
                    f"pool '{budget_pool}' limit {configured} conflicts with journaled limit {journaled}"
                )
            return journaled
        if configured is None:
            raise ValueError(f"unknown budget pool '{budget_pool}'")
        if journal_it:
            self.journal.append(
                "RESERVATION_POOL_CONFIGURED", f"pool:{budget_pool}", f"pool-config:{budget_pool}",
                {"budget_pool": budget_pool, "limit": configured},
            )
            self.projection.replay()
        return configured

    def reserved_amount(self, budget_pool: str) -> int:
        """Total reserved + applied + unknown exposure; only proven ABSENT releases capacity."""
        self.projection.replay()
        row = self.projection.conn.execute(
            """SELECT COALESCE(SUM(amount), 0) FROM auth_reservations
               WHERE budget_pool=? AND state != 'ABSENT'""",
            (budget_pool,),
        ).fetchone()
        return int(row[0]) if row else 0

    def remaining_capacity(self, budget_pool: str) -> int:
        return max(0, self._limit(budget_pool, journal_it=False) - self.reserved_amount(budget_pool))

    def prepare(
        self,
        *,
        effect_key: str,
        task: str,
        epoch_id: str,
        incarnation: int,
        budget_pool: str,
        amount: int,
        destination: str,
        payload: dict[str, Any],
        dependency_class: str = "DEPENDENT",
        lease_id: str | None = None,
        request_deadline_s: int | None = None,
    ) -> PreparedReservation:
        """Atomically verify fence and finite capacity, then journal EFFECT_PREPARED."""
        if (
            type(effect_key) is not str
            or not effect_key
            or type(task) is not str
            or not task
            or type(epoch_id) is not str
            or not epoch_id
            or type(budget_pool) is not str
            or not budget_pool
            or type(amount) is not int
            or amount <= 0
            or dependency_class not in ("DEPENDENT", "INDEPENDENT")
            or (lease_id is not None and (type(lease_id) is not str or not lease_id))
            or (request_deadline_s is not None and (type(request_deadline_s) is not int or request_deadline_s <= 0))
            or (self.leases is not None and lease_id is None)
        ):
            raise ValueError("invalid PREPARE reservation arguments")

        fp = effect_fingerprint(destination, payload)
        with self._lock, self.journal.sequenced():
            self.projection.validate_fence(incarnation=incarnation, epoch_id=epoch_id, task=task)
            if self.inventory is not None:
                self.inventory.require_unfrozen(task)
            existing = self.projection.conn.execute(
                """SELECT task, epoch_id, incarnation, budget_pool, amount, fingerprint,
                          dependency_class, prepared_seq, state
                   FROM auth_reservations WHERE operation_key=?""",
                (effect_key,),
            ).fetchone()
            if existing is not None:
                if (
                    existing[0] != task
                    or existing[3] != budget_pool
                    or existing[4] != amount
                    or existing[5] != fp
                    or existing[6] != dependency_class
                ):
                    raise JournalConflictError("effect_key reused with changed reservation")
                return PreparedReservation(
                    effect_key=effect_key,
                    task=existing[0],
                    epoch_id=existing[1],
                    incarnation=existing[2],
                    budget_pool=existing[3],
                    amount=existing[4],
                    fingerprint=existing[5],
                    dependency_class=existing[6],
                    prepared_seq=existing[7],
                    state=existing[8],
                )

            self._enforce_earliest_deadline(task, epoch_id, incarnation, lease_id, request_deadline_s)
            limit = self._limit(budget_pool, journal_it=True)
            used = self.reserved_amount(budget_pool)
            if used + amount > limit:
                raise CapacityExceededError(
                    f"budget pool '{budget_pool}' exhausted ({used}+{amount} > {limit})"
                )

            entry = self.journal.append(
                "EFFECT_PREPARED",
                task,
                f"prepare:{effect_key}",
                {
                    "effect_key": effect_key,
                    "epoch_id": epoch_id,
                    "budget_pool": budget_pool,
                    "amount": amount,
                    "fingerprint": fp,
                    "dependency_class": dependency_class,
                },
                fence=f"inc:{incarnation}",
                incarnation=incarnation,
            )
            self.projection.replay()
            return PreparedReservation(
                effect_key=effect_key,
                task=task,
                epoch_id=epoch_id,
                incarnation=incarnation,
                budget_pool=budget_pool,
                amount=amount,
                fingerprint=fp,
                dependency_class=dependency_class,
                prepared_seq=entry.sequence,
                state="PREPARED",
            )

    def _enforce_earliest_deadline(self, task, epoch_id, incarnation, lease_id, request_deadline_s) -> None:
        """PREPARE is a boundary: the earliest of request, lease and epoch expiry applies (conservatively)."""
        if self.leases is not None:
            lease = self.leases.validate_lease(lease_id, incarnation=incarnation, connected=True)
            if lease["task"] != task or lease["epoch_id"] != epoch_id:
                raise FenceViolationError(f"lease '{lease_id}' is not bound to ({task}, {epoch_id})")
            reading = self.leases.clock.read()
            wall = max(reading.wall_s, self.leases.clock.max_wall_seen())
            uncertainty = self.leases.clock.clock_uncertainty_s
        else:
            wall, uncertainty = float(self.journal.clock()), 0.0
        deadlines = [int(self.projection.get_epoch(epoch_id)["deadline"])]
        if request_deadline_s is not None:
            deadlines.append(request_deadline_s)
        if wall >= min(deadlines) - uncertainty:
            raise LeaseExpiredError("request or epoch deadline reached; PREPARE refused")

    def has_blocking_ambiguity(self, task: str) -> bool:
        """True if any DEPENDENT effect for task is unresolved (CLAIMED or UNKNOWN_EFFECT)."""
        self.projection.replay()
        row = self.projection.conn.execute(
            """SELECT 1 FROM auth_reservations
               WHERE task=? AND dependency_class='DEPENDENT'
                 AND state IN ('CLAIMED', 'UNKNOWN_EFFECT')""",
            (task,),
        ).fetchone()
        return row is not None
