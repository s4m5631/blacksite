"""Operation context: the runtime enforcement point for every scan.

Every network action a module takes must call `ctx.check(candidate)` first. It enforces, in this order:
  1. the global emergency stop (re-read from the database on every call, so a stop takes effect mid-scan),
  2. the workspace scope (targets are re-read each time, so removing a target also takes effect mid-scan),
  3. the workspace request-rate limit.
"""
import threading

from sqlalchemy import select

from .models import Target
from .ratelimit import RateLimiter
from .scope import ScopeError, check_scope, emergency_stop_active


class OperationStopped(Exception):
    """Raised when the emergency stop is engaged (or the scan was cancelled)."""


class OpContext:
    def __init__(self, factory, workspace_id: int, user_id: int | None, scan_id: int | None,
                 max_rps: float, timeout: float):
        self.factory = factory            # sessionmaker: contexts open short-lived sessions so they always see fresh data
        self.workspace_id, self.user_id, self.scan_id = workspace_id, user_id, scan_id
        self.timeout = float(timeout)
        self.limiter = RateLimiter(max_rps, burst=1)
        self.cancelled = threading.Event()
        self.requests = 0                 # number of guarded actions performed (reported in scan summaries)
        self.stats: dict = {}             # progress a module reports; becomes the scan summary if the scan is stopped

    def targets(self) -> list[Target]:
        with self.factory() as s:
            return list(s.scalars(select(Target).where(Target.workspace_id == self.workspace_id)))

    def check_stop(self) -> None:
        if self.cancelled.is_set():
            raise OperationStopped("Scan cancelled.")
        with self.factory() as s:
            if emergency_stop_active(s):
                raise OperationStopped("Emergency stop engaged.")

    def check(self, candidate: str, *, rate: bool = True) -> None:
        """Raise OperationStopped / ScopeError unless `candidate` may be contacted right now."""
        self.check_stop()
        decision = check_scope(self.targets(), candidate)
        if not decision.allowed:
            raise ScopeError(decision.reason)
        if rate:
            self.limiter.wait()
        self.requests += 1

    def pace(self) -> None:
        """For lookups that do not contact the target itself (DNS resolver, CT log): stop check + rate limit only."""
        self.check_stop()
        self.limiter.wait()
        self.requests += 1
