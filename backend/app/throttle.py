"""In-memory login throttle: too many failures for one (client, username) pair locks it for a while.

Limits: state lives in this process only (resets on restart, not shared between workers). Behind a reverse
proxy the "client" is the proxy's address, so the lock effectively becomes per-username. Good enough for a
single-instance tool; use a shared store (Redis) before running several API workers.
"""
import threading
import time


class LoginThrottle:
    def __init__(self, max_failures: int, window_seconds: int, clock=time.monotonic):
        self.max, self.window, self._clock = max_failures, window_seconds, clock
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> list[float]:
        cutoff = self._clock() - self.window
        recent = [t for t in self._fails.get(key, []) if t > cutoff]
        if recent:
            self._fails[key] = recent
        else:
            self._fails.pop(key, None)
        return recent

    def retry_after(self, key: str) -> int:
        """Seconds until the key may try again (0 = not locked)."""
        with self._lock:
            recent = self._recent(key)
            if len(recent) < self.max:
                return 0
            return max(1, int(recent[0] + self.window - self._clock()) + 1)

    def fail(self, key: str) -> None:
        with self._lock:
            self._recent(key)
            self._fails.setdefault(key, []).append(self._clock())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)
