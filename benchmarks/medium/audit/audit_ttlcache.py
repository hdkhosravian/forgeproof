"""Audit for TTLCache (ttlcache.py). Oracle: a brute-force model (recency list with store times) and an injected clock."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from ttlcache import TTLCache  # noqa: E402

a = Audit()
R = a.rng
MISS = object()


class Model:
    def __init__(self, capacity, ttl, clock):
        self.capacity, self.ttl, self.clock = capacity, ttl, clock
        self.items = []  # [key, value, stored_at], least recently used first

    def live(self):
        now = self.clock()
        self.items = [it for it in self.items if now - it[2] < self.ttl]

    def put(self, key, value):
        self.live()
        self.items = [it for it in self.items if it[0] != key] + [[key, value, self.clock()]]
        while len(self.items) > self.capacity:
            self.items.pop(0)

    def get(self, key, default=None):
        self.live()
        for i, it in enumerate(self.items):
            if it[0] == key:
                self.items.append(self.items.pop(i))
                return it[1]
        return default

    def __len__(self):
        self.live()
        return len(self.items)


def run_ops(capacity, ttl, steps, keys, ops):
    t = [R.choice([0, 0.5, 1000])]
    clock = lambda: t[0]  # noqa: E731
    cache, model = TTLCache(capacity, ttl, clock=clock), Model(capacity, ttl, clock)
    log = []
    for _ in range(ops):
        r = R.random()
        if r < 0.25:
            t[0] += R.choice(steps)
            log.append(("tick", t[0]))
        elif r < 0.6:
            k, v = R.choice(keys), R.randint(0, 99)
            log.append(("put", k, v))
            cache.put(k, v)
            model.put(k, v)
        elif r < 0.9:
            k = R.choice(keys)
            log.append(("get", k))
            expect(cache.get(k, MISS), model.get(k, MISS), log[-12:])
        else:
            log.append(("len",))
            expect(len(cache), len(model), log[-12:])
    for k in keys:  # final sweep of every key
        expect(cache.get(k, MISS), model.get(k, MISS), log[-12:] + [("final get", k)])


@a.rule("model_lru_and_expiry")
def _():
    for _ in range(400):
        run_ops(R.randint(1, 5), R.choice([1, 3, 10]), [0, 1, 1, 2, 3, 5], list("abcdefg"), R.randint(5, 60))


@a.rule("lru_eviction_without_expiry")
def _():
    for _ in range(300):
        run_ops(R.randint(1, 6), 10**9, [0, 1], list("abcdefghij"), 80)


@a.rule("expiry_boundary_is_inclusive")
def _():
    for ttl in (1, 5, 10, 2.5):
        t = [100]
        c = TTLCache(3, ttl, clock=lambda: t[0])
        c.put("a", 1)
        t[0] = 100 + ttl - 0.25
        expect(c.get("a"), 1, f"ttl={ttl} just before expiry")
        t[0] = 100 + ttl
        expect(c.get("a", "gone"), "gone", f"ttl={ttl} at clock()-stored_at == ttl")
        expect(len(c), 0, f"ttl={ttl} len after expiry")


@a.rule("put_update_restarts_age_get_does_not")
def _():
    t = [0]
    c = TTLCache(2, 10, clock=lambda: t[0])
    c.put("a", 1)
    t[0] = 7
    c.put("a", 2)
    t[0] = 16
    expect(c.get("a"), 2, "updated key restarted its age")
    t[0] = 17
    expect(c.get("a"), None, "updated key expires 10 after the update")
    c.put("b", 1)
    t[0] = 25
    c.get("b")
    t[0] = 27
    expect(c.get("b"), None, "get must not restart age")


@a.rule("expired_entries_do_not_count_toward_capacity")
def _():
    t = [0]
    c = TTLCache(2, 10, clock=lambda: t[0])
    c.put("a", 1)
    t[0] = 1
    c.put("b", 2)
    c.get("a")  # a is now most recent but stored earlier
    t[0] = 10   # a expired, b live
    c.put("c", 3)
    expect((c.get("b"), c.get("c"), c.get("a"), len(c)), (2, 3, None, 2), "expired a must not cost live b its slot")


@a.rule("len_counts_live_entries_only")
def _():
    t = [0]
    c = TTLCache(5, 4, clock=lambda: t[0])
    for i, k in enumerate("abcd"):
        t[0] = i
        c.put(k, i)
    for now, want in [(3, 4), (4, 3), (5, 2), (6, 1), (7, 0)]:
        t[0] = now
        expect(len(c), want, f"len at t={now}")


@a.rule("stored_falsy_values_and_default")
def _():
    c = TTLCache(3, 10, clock=lambda: 0)
    for k, v in [("z", 0), ("n", None), ("e", "")]:
        c.put(k, v)
    expect((c.get("z", "d"), c.get("n", "d"), c.get("e", "d"), c.get("x", "d"), c.get("x")), (0, None, "", "d", None), "values")


@a.error("capacity_below_one_raises")
def _():
    for cap in (0, -1, -100):
        raises(lambda: TTLCache(cap, 10, clock=lambda: 0), ValueError, f"capacity={cap}")
    for _ in range(100):
        cap = R.randint(-10**6, 0)
        raises(lambda: TTLCache(cap, R.choice([1, 10]), clock=lambda: 0), ValueError, f"capacity={cap}")


@a.robust("20000_ops_capacity_100")
def _():
    timed_call("from ttlcache import TTLCache\nt = [0]\nc = TTLCache(100, 50, clock=lambda: t[0])\n"
               "for i in range(20000):\n    t[0] = i // 10\n    c.put(i % 300, i)\n    c.get((i * 7) % 300)\n"
               "assert len(c) == 100", timeout=10)


a.finish()
