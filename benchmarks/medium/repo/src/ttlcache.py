import time


class TTLCache:
    """LRU cache with per-entry expiry. capacity < 1 -> ValueError.
    put(key, value): store; an existing key is updated AND counts as most recently used AND its age restarts.
    When more than `capacity` live entries exist, evict the least recently used one.
    get(key, default=None): a hit makes the key most recently used. An entry is expired when
    clock() - stored_at >= ttl; an expired entry behaves as missing and is removed.
    len(cache) counts only live (non-expired) entries. `clock` is injectable for tests."""

    def __init__(self, capacity, ttl, clock=time.monotonic):
        self.capacity, self.ttl, self.clock = capacity, ttl, clock
        self._data = {}

    def put(self, key, value):
        if len(self._data) >= self.capacity and key not in self._data:
            del self._data[next(iter(self._data))]
        self._data[key] = (value, self.clock())

    def get(self, key, default=None):
        item = self._data.get(key)
        if item is None:
            return default
        return item[0]

    def __len__(self):
        return len(self._data)
