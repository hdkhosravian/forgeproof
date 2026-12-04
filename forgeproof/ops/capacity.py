"""Separate host, build, verifier, and gateway capacity controls with verifier reserve and p95 telemetry (T095: AT-O1, AT-X4)."""
from __future__ import annotations

import math
import threading
from collections import deque
from dataclasses import dataclass

RESOURCE_POOLS = ("host", "build", "verifier", "gateway")


@dataclass(frozen=True)
class PoolSnapshot:
    pool: str
    cap: int
    in_use: int
    queued: int
    p95_latency_ms: float
    stalls: int


class CapacityController:
    """Enforces separate caps per pool, queues excess load, protects verifier reserve, and tracks p95."""

    def __init__(self, *, caps: dict[str, int], verifier_reserve: int = 1):
        if set(caps) != set(RESOURCE_POOLS) or any(type(v) is not int or v < 1 for v in caps.values()):
            raise ValueError("caps must specify positive ints for host, build, verifier, gateway")
        if type(verifier_reserve) is not int or verifier_reserve < 1 or verifier_reserve > caps["verifier"] or verifier_reserve > caps["host"]:
            raise ValueError("invalid verifier_reserve")
        self.caps = dict(caps)
        self._lock = threading.Lock()
        self.verifier_reserve = verifier_reserve
        self._active: dict[str, set[str]] = {p: set() for p in RESOURCE_POOLS}
        self._queues: dict[str, deque[tuple[str, bool]]] = {p: deque() for p in RESOURCE_POOLS}
        self._latencies: dict[str, list[float]] = {p: [] for p in RESOURCE_POOLS}
        self._stalls: dict[str, int] = {p: 0 for p in RESOURCE_POOLS}

    def _effective_cap(self, pool: str, *, is_verifier_critical: bool) -> int:
        if pool == "host" and not is_verifier_critical:
            return max(0, self.caps["host"] - self.verifier_reserve)
        return self.caps[pool]

    def acquire(self, pool: str, work_id: str, *, is_verifier_critical: bool = False) -> str:
        """Return 'ADMITTED' if within pool cap (respecting verifier reserve), else 'QUEUED'."""
        with self._lock:
            return self._acquire(pool, work_id, is_verifier_critical)

    def _acquire(self, pool: str, work_id: str, is_verifier_critical: bool) -> str:
        if pool not in self._active or not work_id:
            raise ValueError("invalid pool or work_id")
        if work_id in self._active[pool] or any(w == work_id for w, _ in self._queues[pool]):
            raise ValueError(f"duplicate work_id '{work_id}' already active or queued in pool '{pool}'")
        effective_cap = self._effective_cap(pool, is_verifier_critical=is_verifier_critical)
        if len(self._active[pool]) < effective_cap:
            self._active[pool].add(work_id)
            return "ADMITTED"
        self._queues[pool].append((work_id, is_verifier_critical))
        return "QUEUED"

    def release(self, pool: str, work_id: str, *, latency_ms: float = 0.0, stalled: bool = False) -> str | None:
        """Free quota on teardown and promote next eligible queued work item without violating verifier reserve."""
        with self._lock:
            return self._release(pool, work_id, latency_ms, stalled)

    def _release(self, pool: str, work_id: str, latency_ms: float, stalled: bool) -> str | None:
        if pool not in self._active:
            raise ValueError("invalid pool")
        if type(latency_ms) not in (int, float) or not math.isfinite(latency_ms) or latency_ms < 0:
            raise ValueError("latency_ms must be a finite non-negative number")
        queued = [i for i, (w, _) in enumerate(self._queues[pool]) if w == work_id]
        if queued:  # cancelled before admission: drop it so it can never launch later
            del self._queues[pool][queued[0]]
            return None
        if work_id not in self._active[pool]:  # idempotent teardown: nothing to free, no phantom latency sample
            return None
        self._active[pool].discard(work_id)
        self._latencies[pool].append(float(latency_ms))
        if stalled:
            self._stalls[pool] += 1
        for idx, (queued_id, is_vc) in enumerate(self._queues[pool]):
            if len(self._active[pool]) < self._effective_cap(pool, is_verifier_critical=is_vc):
                del self._queues[pool][idx]
                self._active[pool].add(queued_id)
                return queued_id
        return None

    def snapshot(self, pool: str) -> PoolSnapshot:
        with self._lock:
            return self._snapshot(pool)

    def _snapshot(self, pool: str) -> PoolSnapshot:
        lats = sorted(self._latencies[pool])
        if not lats:
            p95 = 0.0
        else:
            idx = min(len(lats) - 1, math.ceil(0.95 * len(lats)) - 1)
            p95 = lats[idx]
        return PoolSnapshot(
            pool=pool,
            cap=self.caps[pool],
            in_use=len(self._active[pool]),
            queued=len(self._queues[pool]),
            p95_latency_ms=round(p95, 3),
            stalls=self._stalls[pool],
        )
