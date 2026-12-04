"""Bounded leases with earliest-deadline enforcement and suspend-aware clocks (T043)."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable

from .journal import AuthorityJournal, JournalConflictError
from .projection import AuthorityProjection, FenceViolationError


class LeaseExpiredError(PermissionError):
    """Lease or epoch deadline has elapsed, or clock/connection state invalidated it."""


@dataclass(frozen=True)
class ClockReading:
    wall_s: float
    monotonic_s: float
    boottime_s: float


class SuspendAwareClock:
    """Combines wall, monotonic, and suspend-aware boottime readings with uncertainty."""

    def __init__(
        self,
        wall_fn: Callable[[], float],
        monotonic_fn: Callable[[], float],
        boottime_fn: Callable[[], float],
        *,
        clock_uncertainty_s: float = 1.0,
    ):
        if type(clock_uncertainty_s) not in (int, float) or clock_uncertainty_s < 0 or not math.isfinite(clock_uncertainty_s):
            raise ValueError("invalid clock_uncertainty_s")
        self._wall_fn = wall_fn
        self._monotonic_fn = monotonic_fn
        self._boottime_fn = boottime_fn
        self.clock_uncertainty_s = float(clock_uncertainty_s)
        self._max_wall_seen = -math.inf

    def read(self) -> ClockReading:
        wall = float(self._wall_fn())
        mono = float(self._monotonic_fn())
        boot = float(self._boottime_fn())
        if not all(math.isfinite(x) and x >= 0 for x in (wall, mono, boot)):
            raise ValueError("invalid clock reading")
        if wall > self._max_wall_seen:
            self._max_wall_seen = wall
        return ClockReading(wall, mono, boot)

    def max_wall_seen(self) -> float:
        return self._max_wall_seen


@dataclass(frozen=True)
class BoundedLease:
    lease_id: str
    epoch_id: str
    task: str
    workload: str
    incarnation: int
    generation: int
    issued_wall_s: int
    effective_deadline_wall_s: int
    monotonic_deadline_s: float
    boottime_deadline_s: float
    clock_uncertainty_s: float


class LeaseManager:
    """Issues and validates bounded leases anchored in the authority journal."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        clock: SuspendAwareClock,
    ):
        self.journal = journal
        self.projection = projection
        self.clock = clock

    def issue_lease(
        self,
        *,
        lease_id: str,
        task: str,
        epoch_id: str,
        workload: str,
        incarnation: int,
        generation: int,
        request_deadline_s: int,
        lease_deadline_s: int,
        operation_key: str,
    ) -> BoundedLease:
        if any(type(v) is not str or not v for v in (lease_id, task, epoch_id, workload, operation_key)):
            raise ValueError("invalid lease parameters")
        if any(type(v) is not int or v <= 0 for v in (request_deadline_s, lease_deadline_s)):
            raise ValueError("deadlines must be positive integers")

        with self.journal.sequenced():
            prior = self.journal.find_by_operation_key(operation_key)
            if prior is not None:
                # Lost-response replay returns the originally journaled bounds, never freshly extended ones.
                b = prior.body
                if (
                    prior.event_type != "LEASE_ISSUED"
                    or prior.entity != task
                    or (b["lease_id"], b["epoch_id"], b["workload"], b["incarnation"], b["generation"])
                    != (lease_id, epoch_id, workload, incarnation, generation)
                ):
                    raise JournalConflictError(f"operation_key '{operation_key}' reused with different lease")
                return BoundedLease(
                    lease_id=lease_id,
                    epoch_id=epoch_id,
                    task=task,
                    workload=workload,
                    incarnation=incarnation,
                    generation=generation,
                    issued_wall_s=int(b["issued_wall_s"]),
                    effective_deadline_wall_s=int(b["effective_deadline_wall_s"]),
                    monotonic_deadline_s=b["monotonic_deadline_ms"] / 1000.0,
                    boottime_deadline_s=b["boottime_deadline_ms"] / 1000.0,
                    clock_uncertainty_s=b["clock_uncertainty_ms"] / 1000.0,
                )
            self.projection.validate_fence(
                incarnation=incarnation,
                epoch_id=epoch_id,
                generation=generation,
                task=task,
            )
            if self.projection.conn.execute("SELECT 1 FROM auth_leases WHERE lease_id=?", (lease_id,)).fetchone():
                raise ValueError(f"lease_id '{lease_id}' already issued; closed or fenced leases are never revived")
            epoch = self.projection.get_epoch(epoch_id)
            if epoch is None or epoch["task"] != task:
                raise FenceViolationError("epoch does not match task")

            now = self.clock.read()
            effective_wall = min(request_deadline_s, lease_deadline_s, int(epoch["deadline"]))
            # Subtract uncertainty conservatively when converting to elapsed deadlines.
            remaining = (effective_wall - now.wall_s) - self.clock.clock_uncertainty_s
            if remaining <= 0:
                raise LeaseExpiredError("earliest deadline already elapsed")

            mono_deadline = now.monotonic_s + remaining
            boot_deadline = now.boottime_s + remaining

            self.journal.append(
                "LEASE_ISSUED",
                task,
                operation_key,
                {
                    "lease_id": lease_id,
                    "epoch_id": epoch_id,
                    "workload": workload,
                    "incarnation": incarnation,
                    "generation": generation,
                    "issued_wall_s": int(now.wall_s),
                    "effective_deadline_wall_s": effective_wall,
                    "monotonic_deadline_ms": int(mono_deadline * 1000),
                    "boottime_deadline_ms": int(boot_deadline * 1000),
                    "clock_uncertainty_ms": int(self.clock.clock_uncertainty_s * 1000),
                },
                fence=f"inc:{incarnation}:gen:{generation}",
                incarnation=incarnation,
            )
            self.projection.replay()
        return BoundedLease(
            lease_id=lease_id,
            epoch_id=epoch_id,
            task=task,
            workload=workload,
            incarnation=incarnation,
            generation=generation,
            issued_wall_s=int(now.wall_s),
            effective_deadline_wall_s=effective_wall,
            monotonic_deadline_s=mono_deadline,
            boottime_deadline_s=boot_deadline,
            clock_uncertainty_s=self.clock.clock_uncertainty_s,
        )

    def validate_lease(
        self,
        lease_id: str,
        *,
        incarnation: int,
        connected: bool = True,
    ) -> dict:
        """Revalidate lease against earliest deadline, suspend-aware boottime, backward wall jumps, and disconnect."""
        if not connected:
            raise LeaseExpiredError("disconnected lease authority cannot be extended")
        self.projection.replay()
        row = self.projection.conn.execute(
            """SELECT lease_id, epoch_id, task, workload, incarnation, generation,
                      issued_wall_s, effective_deadline_wall_s, monotonic_deadline_s,
                      boottime_deadline_s, clock_uncertainty_s, status
               FROM auth_leases WHERE lease_id=?""",
            (lease_id,),
        ).fetchone()
        if row is None:
            raise FenceViolationError(f"unknown lease '{lease_id}'")
        (
            lid,
            epoch_id,
            task,
            workload,
            lease_inc,
            generation,
            issued_wall_s,
            eff_wall,
            mono_dl,
            boot_dl,
            uncertainty,
            status,
        ) = row
        if status != "active":
            raise LeaseExpiredError(f"lease '{lid}' is {status}")
        if lease_inc != incarnation:
            raise FenceViolationError("lease incarnation mismatch")

        self.projection.validate_fence(
            incarnation=incarnation,
            epoch_id=epoch_id,
            generation=generation,
            task=task,
        )

        reading = self.clock.read()
        # A backward wall-clock jump NEVER prolongs old authority.
        conservative_wall = max(reading.wall_s, self.clock.max_wall_seen())
        if reading.wall_s < issued_wall_s:
            raise LeaseExpiredError("backward wall-clock jump invalidated lease")
        if conservative_wall >= (eff_wall - uncertainty):
            raise LeaseExpiredError("lease wall-clock deadline reached")
        if reading.monotonic_s >= mono_dl:
            raise LeaseExpiredError("lease monotonic deadline reached")
        if reading.boottime_s >= boot_dl:
            raise LeaseExpiredError("lease suspend-aware boottime deadline reached")

        return {
            "lease_id": lid,
            "epoch_id": epoch_id,
            "task": task,
            "workload": workload,
            "incarnation": lease_inc,
            "generation": generation,
            "effective_deadline_wall_s": eff_wall,
        }

    def close_lease(
        self,
        lease_id: str,
        *,
        task: str,
        status: str,
        operation_key: str,
        epoch_id: str | None = None,
        incarnation: int | None = None,
    ) -> None:
        if status not in ("completed", "canceled", "expired", "fenced"):
            raise ValueError("invalid lease closure status")
        if any(type(v) is not str or not v for v in (lease_id, task, operation_key)):
            raise ValueError("invalid lease closure arguments")
        with self.journal.sequenced():
            self.projection.replay()
            row = self.projection.conn.execute(
                "SELECT task, epoch_id, incarnation, status FROM auth_leases WHERE lease_id=?",
                (lease_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"cannot close unknown lease '{lease_id}'")
            bound_task, bound_epoch_id, bound_incarnation, _current_status = row
            if bound_task != task:
                raise FenceViolationError(
                    f"lease '{lease_id}' belongs to task '{bound_task}', not '{task}'"
                )
            if epoch_id is not None and bound_epoch_id != epoch_id:
                raise FenceViolationError(
                    f"lease '{lease_id}' belongs to epoch '{bound_epoch_id}', not '{epoch_id}'"
                )
            if incarnation is not None:
                if int(bound_incarnation) != incarnation:
                    raise FenceViolationError(
                        f"lease '{lease_id}' belongs to incarnation {bound_incarnation}, not {incarnation}"
                    )
                live_inc = self.projection.active_incarnation()
                if live_inc > 0 and incarnation != live_inc:
                    raise FenceViolationError(
                        f"stale incarnation {incarnation} cannot close lease under live incarnation {live_inc}"
                    )
            self.journal.append(
                "LEASE_CLOSED",
                bound_task,
                operation_key,
                {"lease_id": lease_id, "epoch_id": bound_epoch_id, "status": status},
            )
            self.projection.replay()
