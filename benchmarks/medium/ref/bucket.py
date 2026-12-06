import time


class TokenBucket:
    def __init__(self, capacity, rate, clock=time.monotonic):
        self.capacity, self.rate, self.clock = capacity, rate, clock
        self.tokens = float(capacity)
        self.last = clock()

    def allow(self, n=1):
        if n <= 0:
            raise ValueError("n")
        now = self.clock()
        if now > self.last:
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
            self.last = now
        if n > self.capacity or self.tokens < n:
            return False
        self.tokens -= n
        return True
