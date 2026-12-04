"""Signed-input job protocol, terminal/child join validation, and worker watchdog (T053)."""
from __future__ import annotations

import hashlib
import os
import re
import resource
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager
from .host import QualifiedWorkerHost
from .sandbox import ResourceQuotas

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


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
    status: str  # "COMPLETED" | "INCOMPLETE" | "CANCELED" | "WATCHDOG_KILLED" | "STARTUP_TIMEOUT"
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
        self._active_procs: dict[str, subprocess.Popen[Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _kill_process_group(proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass

    def run_job(
        self,
        *,
        job_id: str,
        lease_id: str,
        incarnation: int,
        signed_input_digest: str,
        worker_fn: Callable[[str, Callable[[], bool]], list[JobEvent]],
        controller_connected_fn: Callable[[], bool] = lambda: True,
        watchdog_interval_s: float = 0.02,
        startup_timeout_s: float | None = None,
    ) -> JobResult:
        """Start a supervised job inside a fresh guest and actively enforce disconnect/expiry watchdog.

        With `startup_timeout_s`, the worker must prove startup by calling its heartbeat (or finishing) in time;
        otherwise the job ends as STARTUP_TIMEOUT (an infrastructure stall, never a model failure) and the guest is
        torn down (AT-O1). An in-process worker thread cannot be killed, only abandoned after its guest is gone.
        """
        if type(job_id) is not str or not job_id or type(signed_input_digest) is not str or not _HEX64.fullmatch(signed_input_digest):
            raise ValueError("invalid job parameters")
        guest_box: list[str] = []
        result = self._run_job(
            job_id=job_id,
            lease_id=lease_id,
            incarnation=incarnation,
            worker_fn=worker_fn,
            controller_connected_fn=controller_connected_fn,
            watchdog_interval_s=watchdog_interval_s,
            guest_box=guest_box,
            startup_timeout_s=startup_timeout_s,
        )
        # Teardown ran in _run_job's finally; report what the host actually observed, not an assumption.
        return replace(result, teardown_observed=self.host.guest_torn_down(guest_box[0]))

    def _run_job(
        self,
        *,
        job_id: str,
        lease_id: str,
        incarnation: int,
        worker_fn: Callable[[str, Callable[[], bool]], list[JobEvent]],
        controller_connected_fn: Callable[[], bool],
        watchdog_interval_s: float,
        guest_box: list[str],
        startup_timeout_s: float | None = None,
    ) -> JobResult:
        with self._lock:
            if job_id in self._active_jobs:
                raise ValueError(f"job '{job_id}' is already active")
        guest = self.host.launch_guest(
            lease_id=lease_id,
            incarnation=incarnation,
            connected=controller_connected_fn(),
        )
        guest_box.append(guest.guest_id)
        with self._lock:
            self._active_jobs[job_id] = guest.guest_id

        done_event = threading.Event()
        watchdog_event = threading.Event()
        watchdog_reason: list[str] = []
        watchdog_status: list[str] = []
        worker_events: list[JobEvent] = []
        worker_error: list[BaseException] = []

        started_event = threading.Event()
        t0 = time.monotonic()

        def heartbeat() -> bool:
            started_event.set()
            if not controller_connected_fn():
                return False
            try:
                self.lease_manager.validate_lease(lease_id, incarnation=incarnation, connected=True)
                return True
            except Exception:
                return False

        def worker_runner() -> None:
            try:
                res = worker_fn(guest.guest_id, heartbeat)
                worker_events.extend(res)
            except BaseException as exc:
                worker_error.append(exc)
            finally:
                done_event.set()

        def watchdog_runner() -> None:
            while not done_event.is_set():
                if (
                    startup_timeout_s is not None
                    and not started_event.is_set()
                    and time.monotonic() - t0 >= startup_timeout_s
                ):
                    watchdog_status.append("STARTUP_TIMEOUT")
                    watchdog_reason.append(f"worker did not start within {startup_timeout_s}s; guest killed")
                    watchdog_event.set()
                    with self._lock:
                        proc = self._active_procs.get(job_id)
                    if proc is not None:
                        self._kill_process_group(proc)
                    self.host.teardown_guest(guest.guest_id, reason=f"startup-timeout:{job_id}")
                    return
                if not controller_connected_fn():
                    watchdog_status.append("WATCHDOG_KILLED")
                    watchdog_reason.append("controller disconnected mid-command; worker-side teardown executed")
                    watchdog_event.set()
                    with self._lock:
                        proc = self._active_procs.get(job_id)
                    if proc is not None:
                        self._kill_process_group(proc)
                    self.host.teardown_guest(guest.guest_id, reason=f"watchdog-disconnect:{job_id}")
                    return
                try:
                    self.lease_manager.validate_lease(lease_id, incarnation=incarnation, connected=True)
                except LeaseExpiredError as exc:
                    watchdog_status.append("INCOMPLETE")
                    watchdog_reason.append(f"late result rejected after lease expiry: {exc}")
                    watchdog_event.set()
                    with self._lock:
                        proc = self._active_procs.get(job_id)
                    if proc is not None:
                        self._kill_process_group(proc)
                    self.host.teardown_guest(guest.guest_id, reason=f"watchdog-expiry:{job_id}")
                    return
                except Exception as exc:
                    watchdog_status.append("WATCHDOG_KILLED")
                    watchdog_reason.append(f"lease/fence invalidated mid-command: {exc}")
                    watchdog_event.set()
                    with self._lock:
                        proc = self._active_procs.get(job_id)
                    if proc is not None:
                        self._kill_process_group(proc)
                    self.host.teardown_guest(guest.guest_id, reason=f"watchdog-fence:{job_id}")
                    return
                done_event.wait(timeout=watchdog_interval_s)

        worker_thread = threading.Thread(target=worker_runner, daemon=True)
        watchdog_thread = threading.Thread(target=watchdog_runner, daemon=True)
        try:
            worker_thread.start()
            watchdog_thread.start()

            while not done_event.is_set() and not watchdog_event.is_set():
                done_event.wait(timeout=watchdog_interval_s)

            if watchdog_event.is_set():
                # Watchdog fired; wait briefly for killed worker cleanup, never surface teardown errors.
                done_event.wait(timeout=0.1)
                return JobResult(
                    job_id=job_id,
                    status=watchdog_status[0] if watchdog_status else "WATCHDOG_KILLED",
                    snapshot_digest=None,
                    events=tuple(worker_events),
                    reason=watchdog_reason[0] if watchdog_reason else "watchdog triggered teardown",
                    teardown_observed=True,
                )

            worker_thread.join(timeout=0.1)
            watchdog_thread.join(timeout=0.1)
            if worker_error:
                raise worker_error[0]

            # Post-completion revalidation before accepting any result.
            if not controller_connected_fn():
                return JobResult(
                    job_id=job_id,
                    status="WATCHDOG_KILLED",
                    snapshot_digest=None,
                    events=tuple(worker_events),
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
                    events=tuple(worker_events),
                    reason=f"late result rejected after lease expiry: {exc}",
                    teardown_observed=True,
                )

            return self._validate_events(job_id, worker_events)
        finally:
            done_event.set()
            with self._lock:
                proc = self._active_procs.pop(job_id, None)
                self._active_jobs.pop(job_id, None)
            if proc is not None:
                self._kill_process_group(proc)
            self.host.teardown_guest(guest.guest_id, reason=f"job:{job_id}")

    def run_job_with_startup_backoff(
        self,
        *,
        job_id: str,
        startup_timeout_s: float,
        max_startup_attempts: int = 3,
        base_backoff_s: float = 0.05,
        sleep_fn: Callable[[float], None] = time.sleep,
        **run_kwargs: Any,
    ) -> tuple[JobResult, tuple[str, ...]]:
        """Retry only STARTUP_TIMEOUT, with exponential backoff and a hard attempt cap (AT-O1).

        Every attempt gets a fresh guest and job id; completed, incomplete and failed jobs are never retried here.
        Returns the final result plus each attempt's status, so stalls are recorded rather than counted as failures.
        """
        if type(max_startup_attempts) is not int or max_startup_attempts < 1 or startup_timeout_s <= 0 or base_backoff_s < 0:
            raise ValueError("invalid startup retry bounds")
        statuses: list[str] = []
        result: JobResult | None = None
        for n in range(1, max_startup_attempts + 1):
            result = self.run_job(job_id=f"{job_id}#start{n}", startup_timeout_s=startup_timeout_s, **run_kwargs)
            statuses.append(result.status)
            if result.status != "STARTUP_TIMEOUT":
                break
            if n < max_startup_attempts:
                sleep_fn(base_backoff_s * (2 ** (n - 1)))
        assert result is not None
        if result.status == "STARTUP_TIMEOUT":
            result = replace(result, reason=f"startup timed out on all {len(statuses)} attempts; giving up")
        return result, tuple(statuses)

    def run_subprocess_job(
        self,
        *,
        job_id: str,
        lease_id: str,
        incarnation: int,
        signed_input_digest: str,
        command: list[str],
        controller_connected_fn: Callable[[], bool] = lambda: True,
        watchdog_interval_s: float = 0.02,
        env_overrides: dict[str, str] | None = None,
        quotas: ResourceQuotas | None = None,
    ) -> tuple[JobResult, bytes]:
        """Run a real OS subprocess in its own process group under the active disconnect/expiry watchdog.

        With `quotas`, kernel rlimits (CPU seconds, address space, per-file size) and a wall-clock deadline are
        applied to the child, plus RLIMIT_NPROC = max_processes. NPROC is kernel-enforced but counts every process of
        the real uid and is bypassed by root/CAP_SYS_RESOURCE, so it only caps a guest that runs under its own
        non-root uid; a cgroup pids limit would be the per-guest cap. This is not a VM boundary.
        """
        captured_output: list[bytes] = []

        def _apply_limits() -> None:  # runs in the forked child before exec
            assert quotas is not None
            resource.setrlimit(resource.RLIMIT_CPU, (quotas.max_cpu_seconds, quotas.max_cpu_seconds))
            resource.setrlimit(resource.RLIMIT_AS, (quotas.max_memory_mb * 1024 * 1024,) * 2)
            resource.setrlimit(resource.RLIMIT_FSIZE, (quotas.max_disk_bytes, quotas.max_disk_bytes))
            resource.setrlimit(resource.RLIMIT_NPROC, (quotas.max_processes, quotas.max_processes))

        def _worker(guest_id: str, _heartbeat: Callable[[], bool]) -> list[JobEvent]:
            guest = self.host._guests[guest_id]
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(guest.scratch_root),
                "TMPDIR": str(guest.scratch_root),
            }
            if env_overrides:
                env.update(env_overrides)
            proc = subprocess.Popen(
                command,
                cwd=str(guest.scratch_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=_apply_limits if quotas is not None else None,
            )
            with self._lock:
                self._active_procs[job_id] = proc
            try:
                out, _ = proc.communicate(timeout=quotas.max_elapsed_seconds if quotas is not None else None)
            except subprocess.TimeoutExpired:
                self._kill_process_group(proc)
                out, _ = proc.communicate()
            captured_output.append(out or b"")
            snap_files: dict[str, bytes] = {}
            try:
                if guest.scratch_root.exists():
                    for p in sorted(guest.scratch_root.rglob("*")):
                        if p.is_file() and not p.is_symlink():  # never read host files through guest symlinks
                            snap_files[p.relative_to(guest.scratch_root).as_posix()] = p.read_bytes()
            except FileNotFoundError:
                pass
            snap_digest = self.snapshot_digest(snap_files)
            return [
                JobEvent(1, "snapshot_committed", "parent", {"snapshot_digest": snap_digest}),
                JobEvent(2, "parent_terminal", "parent", {"exit_code": int(proc.returncode)}),
            ]

        result = self.run_job(
            job_id=job_id,
            lease_id=lease_id,
            incarnation=incarnation,
            signed_input_digest=signed_input_digest,
            worker_fn=_worker,
            controller_connected_fn=controller_connected_fn,
            watchdog_interval_s=watchdog_interval_s,
        )
        return result, (captured_output[0] if captured_output else b"")

    def cancel_job(self, job_id: str) -> bool:
        with self._lock:
            guest_id = self._active_jobs.pop(job_id, None)
            proc = self._active_procs.pop(job_id, None)
        if proc is not None:
            self._kill_process_group(proc)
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
                if ev.actor_id in started_children:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason=f"duplicate child start '{ev.actor_id}'",
                    )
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
                if snapshot_digest is not None:
                    return JobResult(
                        job_id=job_id,
                        status="INCOMPLETE",
                        snapshot_digest=None,
                        events=tuple(events),
                        reason="duplicate snapshot checkpoint",
                    )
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
