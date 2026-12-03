"""Separate host, build, verifier, and gateway capacity controls with verifier reserve and p95 telemetry (T095: AT-O1, AT-X4)."""
from __future__ import annotations

import math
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
        if verifier_reserve < 1 or verifier_reserve > caps["verifier"]:
            raise ValueError("invalid verifier_reserve")
        self.caps = dict(caps)
        self.verifier_reserve = verifier_reserve
        self._active: dict[str, set[str]] = {p: set() for p in RESOURCE_POOLS}
        self._queues: dict[str, deque[str]] = {p: deque() for p in RESOURCE_POOLS}
        self._latencies: dict[str, list[float]] = {p: [] for p in RESOURCE_POOLS}
        self._stalls: dict[str, int] = {p: 0 for p in RESOURCE_POOLS}

    def acquire(self, pool: str, work_id: str, *, is_verifier_critical: bool = False) -> str:
        """Return 'ADMITTED' if within pool cap (respecting verifier reserve), else 'QUEUED'."""
        if pool not in self._active or not work_id:
            raise ValueError("invalid pool or work_id")
        effective_cap = self.caps[pool]
        # Non-verifier work cannot consume reserved host capacity needed to keep verifier operational.
        if pool == "host" and not is_verifier_critical:
            effective_cap = max(1, self.caps["host"] - self.verifier_reserve)
        if len(self._active[pool]) < effective_cap:
            self._active[pool].add(work_id)
            return "ADMITTED"
        self._queues[pool].append(work_id)
        return "QUEUED"

    def release(self, pool: str, work_id: str, *, latency_ms: float = 0.0, stalled: bool = False) -> str | None:
        """Free quota on teardown and promote next queued work item if available."""
        if pool not in self._active:
            raise ValueError("invalid pool")
        self._active[pool].discard(work_id)
        self._latencies[pool].append(float(latency_ms))
        if stalled:
            self._stalls[pool] += 1
        if self._queues[pool] and len(self._active[pool]) < self.caps[pool]:
            nxt = self._queues[pool].popleft()
            self._active[pool].add(nxt)
            return nxt
        return None

    def snapshot(self, pool: str) -> PoolSnapshot:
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
