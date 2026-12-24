import pytest

from app.ratelimit import RateLimiter
from app.throttle import LoginThrottle


def test_limiter_spaces_requests():
    t = [0.0]

    def sleep(s):
        t[0] += s

    rl = RateLimiter(2.0, burst=1, clock=lambda: t[0], sleep=sleep)
    for _ in range(5):
        rl.wait()
    assert t[0] == pytest.approx(2.0)   # first request free, then 4 waits of 0.5 s


def test_limiter_burst_is_immediate():
    t = [0.0]
    rl = RateLimiter(1.0, burst=3, clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s))
    for _ in range(3):
        rl.wait()
    assert t[0] == 0


def test_invalid_rate():
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_throttle_locks_and_expires():
    t = [0.0]
    th = LoginThrottle(3, 60, clock=lambda: t[0])
    for _ in range(3):
        assert th.retry_after("k") == 0
        th.fail("k")
    assert 0 < th.retry_after("k") <= 61
    assert th.retry_after("other") == 0
    t[0] = 61
    assert th.retry_after("k") == 0


def test_throttle_reset():
    th = LoginThrottle(1, 60)
    th.fail("k")
    assert th.retry_after("k") > 0
    th.reset("k")
    assert th.retry_after("k") == 0
