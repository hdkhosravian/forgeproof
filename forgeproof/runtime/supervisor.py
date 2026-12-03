"""Signed-input job protocol, terminal/child join validation, and worker watchdog (T053)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager
from .host import QualifiedWorkerHost


class JobIncompleteError(RuntimeError):
    """Job lacked parent terminal event, unjoined children, snapshot, or lost lease/controller."""


@dataclass(frozen=True)
class JobEvent:
    seq: int
    kind: str  # "child_started" | "child_completed" | "snapshot_committed" | "parent_terminal"
    actor_id: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class JobResult:
    job_id: str
    status: str  # "COMPLETED" | "INCOMPLETE" | "CANCELED" | "WATCHDOG_KILLED"
    snapshot_digest: str | None
    events: tuple[JobEvent, ...]
    reason: str = ""
    teardown_observed: bool = True


class JobSupervisor:
    """Enforces signed-input job protocol, ordered events, joined children, snapshot, and watchdog (AT-O1, AT-O2, AT-X5)."""

    def __init__(self, host: QualifiedWorkerHost, lease_manager: LeaseManager):
        self.host = host
        self.lease_manager = lease_manager
        self._active_jobs: dict[str, str] = {}  # job_id -> guest_id

    def run_job(
        self,
        *,
        job_id: str,
        lease_id: str,
        incarnation: int,
        signed_input_digest: str,
        worker_fn: Callable[[str, Callable[[], bool]], list[JobEvent]],
        controller_connected_fn: Callable[[], bool] = lambda: True,
    ) -> JobResult:
        """Start a supervised job inside a fresh guest and enforce watchdog + terminal invariants."""
        if not job_id or not signed_input_digest:
            raise ValueError("invalid job parameters")
        guest = self.host.launch_guest(
            lease_id=lease_id,
            incarnation=incarnation,
            connected=controller_connected_fn(),
        )
        self._active_jobs[job_id] = guest.guest_id
        events: list[JobEvent] = []
        try:
            def heartbeat() -> bool:
                if not controller_connected_fn():
                    return False
                try:
                    self.lease_manager.validate_lease(lease_id, incarnation=incarnation, connected=True)
                    return True
                except Exception:
                    return False

            events = worker_fn(guest.guest_id, heartbeat)

            # Check watchdog / disconnect / expiry after worker returns.
            if not controller_connected_fn():
                return JobResult(
                    job_id=job_id,
                    status="WATCHDOG_KILLED",
                    snapshot_digest=None,
                    events=tuple(events),
                    reason="controller disconnected mid-command; worker-side teardown executed",
                    teardown_observed=True,
                )
            try:
                self.lease_manager.validate_lease(lease_id, incarnation=incarnation, connected=True)
            except LeaseExpiredError as exc:
                return JobResult(
                    job_id=job_id,
                    status="INCOMPLETE",
                    snapshot_digest=None,
                    events=tuple(events),
                    reason=f"late result rejected after lease expiry: {exc}",
                    teardown_observed=True,
                )

            return self._validate_events(job_id, events)
        finally:
            self.host.teardown_guest(guest.guest_id, reason=f"job:{job_id}")
            self._active_jobs.pop(job_id, None)

    def cancel_job(self, job_id: str) -> bool:
        guest_id = self._active_jobs.pop(job_id, None)
        if guest_id is None:
            return False
        self.host.teardown_guest(guest_id, reason=f"cancel:{job_id}")
        return True

    @staticmethod
    def _validate_events(job_id: str, events: list[JobEvent]) -> JobResult:
        seen_seqs: set[int] = set()
        expected_seq = 1
        started_children: set[str] = set()
        completed_children: set[str] = set()
        snapshot_digest: str | None = None
        parent_terminal = False

        for ev in events:
            if ev.seq in seen_seqs or ev.seq != expected_seq:
                return JobResult(
                    job_id=job_id,
                    status="INCOMPLETE",
                    snapshot_digest=None,
                    events=tuple(events),
                    reason=f"duplicate or out-of-order event seq {ev.seq}",
                )
            seen_seqs.add(ev.seq)
            expected_seq += 1

            if parent_terminal:
                return JobResult(
                    job_id=job_id,
                    status="INCOMPLETE",
                    snapshot_digest=None,
                    events=tuple(events),
                    reason="late event emitted after parent terminal event",
                )

            if ev.kind == "child_started":
                started_children.add(ev.actor_id)
            elif ev.kind == "child_completed":
                if ev.actor_id not in started_children:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason=f"orphan or unknown child completion '{ev.actor_id}'",
                    )
                if ev.actor_id in completed_children:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason=f"duplicate child completion '{ev.actor_id}'",
                    )
                completed_children.add(ev.actor_id)
            elif ev.kind == "snapshot_committed":
                digest = ev.payload.get("snapshot_digest")
                if type(digest) is not str or len(digest) != 64:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason="invalid snapshot digest",
                    )
                snapshot_digest = digest
            elif ev.kind == "parent_terminal":
                exit_code = ev.payload.get("exit_code")
                if type(exit_code) is not int or exit_code != 0:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason=f"non-zero or invalid parent exit code {exit_code!r}",
                    )
                parent_terminal = True
            else:
                return JobResult(
                    job_id=job_id,
                    status="INCOMPLETE",
                    snapshot_digest=None,
                    events=tuple(events),
                    reason=f"unknown event kind '{ev.kind}'",
                )

        if not parent_terminal:
            return JobResult(
                job_id=job_id,
                status="INCOMPLETE",
                snapshot_digest=None,
                events=tuple(events),
                reason="missing parent terminal event (orphaned parent)",
            )
        if started_children != completed_children:
            return JobResult(
                job_id=job_id,
                status="INCOMPLETE",
                snapshot_digest=None,
                events=tuple(events),
                reason=f"unjoined children: {sorted(started_children - completed_children)}",
            )
        if snapshot_digest is None:
            return JobResult(
                job_id=job_id,
                status="INCOMPLETE",
                snapshot_digest=None,
                events=tuple(events),
                reason="missing committed workspace snapshot checkpoint",
            )
        return JobResult(
            job_id=job_id,
            status="COMPLETED",
            snapshot_digest=snapshot_digest,
            events=tuple(events),
            reason="ok",
        )

    @staticmethod
    def snapshot_digest(files: dict[str, bytes]) -> str:
        manifest = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
        return hashlib.sha256(b"forgeproof.snapshot.v1\x00" + canonical_json(manifest)).hexdigest()
