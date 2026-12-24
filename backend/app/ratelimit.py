"""Token-bucket rate limiter. Modules wrap outbound requests with `limiter.wait()`.

Not used by any module yet (Stage 1 has no outbound scanning); it is tested and ready for Stage 2.
"""
import threading
import time


class RateLimiter:
    def __init__(self, rate_per_second: float, burst: int = 1, clock=time.monotonic, sleep=time.sleep):
        if rate_per_second <= 0:
            raise ValueError("rate must be positive")
        self.rate, self.capacity = rate_per_second, max(burst, 1)
        self._tokens, self._clock, self._sleep = float(self.capacity), clock, sleep
        self._last = clock()
        self._lock = threading.Lock()

    def wait(self) -> None:
        """Block until one request is allowed."""
        while True:
            with self._lock:
                now = self._clock()
                self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                delay = (1 - self._tokens) / self.rate
            self._sleep(delay)
