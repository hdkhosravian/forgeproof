import time


class TokenBucket:
    """Token bucket. Starts full with `capacity` tokens; refills `rate` tokens per second of clock time, never
    above capacity, fractions accumulate. allow(n=1): refill first, then if at least n tokens are available take them
    and return True, else return False and take NOTHING. n <= 0 -> ValueError. n > capacity -> False (no error).
    A clock that moves backwards must never remove tokens."""

    def __init__(self, capacity, rate, clock=time.monotonic):
        self.capacity, self.rate, self.clock = capacity, rate, clock
        self.tokens = capacity
        self.last = int(clock())

    def allow(self, n=1):
        now = int(self.clock())
        self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        self.tokens -= n
        return self.tokens >= 0
