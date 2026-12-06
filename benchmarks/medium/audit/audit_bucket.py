"""Audit for TokenBucket (bucket.py). Oracle: an exact Fraction model driven by an injected clock.
Clock values and rates are dyadic (multiples of 1/8) so binary floats represent every intermediate exactly."""
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from bucket import TokenBucket  # noqa: E402

a = Audit()
R = a.rng
RATES = [Fraction(1, 8), Fraction(1, 4), Fraction(1, 2), 1, Fraction(3, 2), 2, 3, Fraction(5, 2), 4, 10]
STEPS = [0, 0, Fraction(1, 8), Fraction(1, 4), Fraction(1, 2), Fraction(3, 8), 1, 2, 3, 7]


class Model:
    def __init__(self, capacity, rate, now):
        self.capacity, self.rate, self.tokens, self.last = capacity, Fraction(rate), Fraction(capacity), now

    def allow(self, n, now):  # the clock only moves forward here
        self.tokens = min(Fraction(self.capacity), self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False


def num(x):
    return float(x) if isinstance(x, Fraction) else x


def run(capacity, rate, ops, max_n):
    t = [Fraction(R.choice([0, 1, 1000, 12345])) + Fraction(R.randint(0, 7), 8)]
    b = TokenBucket(capacity, num(rate), clock=lambda: float(t[0]))
    m = Model(capacity, rate, t[0])
    log = [("new", capacity, rate, float(t[0]))]
    for _ in range(ops):
        if R.random() < 0.4:
            t[0] += R.choice(STEPS)
        n = R.randint(1, max_n)
        log.append(("allow", n, float(t[0])))
        expect(b.allow(n), m.allow(n, t[0]), log[-12:])


@a.rule("starts_full")
def _():
    for cap in (1, 2, 5, 17):
        t = [3.5]
        b = TokenBucket(cap, 1, clock=lambda: t[0])
        expect(b.allow(cap), True, f"cap={cap} take all at once")
        expect(b.allow(1), False, f"cap={cap} then empty")


@a.rule("refill_rate_and_fractions_accumulate")
def _():
    for _ in range(400):
        run(R.randint(1, 10), R.choice(RATES), R.randint(5, 50), 4)


@a.rule("never_above_capacity")
def _():
    for cap, rate in [(3, 1), (5, 10), (1, 0.5), (10, 2.5)]:
        t = [0.0]
        b = TokenBucket(cap, rate, clock=lambda: t[0])
        t[0] = 1000.0
        expect(b.allow(cap), True, f"cap={cap} after long idle")
        expect(b.allow(1), False, f"cap={cap} refill must not exceed capacity")


@a.rule("failed_allow_takes_nothing")
def _():
    for _ in range(300):
        cap = R.randint(2, 10)
        t = [0.0]
        b = TokenBucket(cap, 1, clock=lambda: t[0])
        k = R.randint(1, cap - 1)
        expect(b.allow(k), True, "first take")
        left = cap - k
        for _ in range(R.randint(1, 4)):
            expect(b.allow(R.randint(left + 1, cap + 3)), False, f"cap={cap} left={left} too many")
        expect(b.allow(left), True, f"cap={cap}: the {left} remaining tokens must still be there")
        expect(b.allow(1), False, "now empty")


@a.rule("n_above_capacity_returns_false")
def _():
    for cap in (1, 3, 8):
        t = [0.0]
        b = TokenBucket(cap, 5, clock=lambda: t[0])
        for n in (cap + 1, cap * 10):
            expect(b.allow(n), False, f"cap={cap} n={n}")
        expect(b.allow(cap), True, f"cap={cap} still full after rejected over-capacity requests")


@a.rule("backwards_clock_never_removes_tokens")
def _():
    for _ in range(300):
        cap = R.randint(2, 8)
        t = [100.0]
        b = TokenBucket(cap, 1, clock=lambda: t[0])
        k = R.randint(1, cap - 1)
        expect(b.allow(k), True, "first take")
        t[0] = 100.0 - R.choice([0.5, 1, 5, 50, 100])
        expect(b.allow(cap - k), True, f"cap={cap}: {cap - k} tokens left before the clock went back to {t[0]}")


@a.error("n_not_positive_raises")
def _():
    t = [0.0]
    b = TokenBucket(5, 1, clock=lambda: t[0])
    for n in (0, -1, -5, -10**9):
        raises(lambda: b.allow(n), ValueError, f"n={n}")
    for _ in range(200):
        n = R.randint(-10**6, 0)
        raises(lambda: b.allow(n), ValueError, f"n={n}")


@a.robust("200000_allow_calls")
def _():
    timed_call("from bucket import TokenBucket\nt = [0.0]\nb = TokenBucket(100, 1000, clock=lambda: t[0])\n"
               "ok = 0\nfor i in range(200000):\n    t[0] = i / 1024\n    ok += b.allow(1)\nassert 0 < ok <= 200000",
               timeout=10)


a.finish()
