import asyncio

import pytest

from domain_sweep.ratelimit import HostLimiter, TokenBucket, with_retry


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    async def sleep(self, delay):
        self.sleeps.append(delay)
        self.now += delay


async def test_token_bucket_spaces_calls():
    clock = FakeClock()
    bucket = TokenBucket(rate=10, capacity=1, _clock=clock, _sleep=clock.sleep)
    for _ in range(3):
        await bucket.acquire()
    assert clock.now >= 0.2 - 1e-9
    assert clock.now < 0.3


async def test_token_bucket_burst_up_to_capacity():
    clock = FakeClock()
    bucket = TokenBucket(rate=10, capacity=3, _clock=clock, _sleep=clock.sleep)
    for _ in range(3):
        await bucket.acquire()
    assert clock.now == 0.0
    assert clock.sleeps == []


async def test_with_retry_succeeds_after_failures():
    calls = {"n": 0}

    async def f():
        calls["n"] += 1
        if calls["n"] < 3:
            raise TimeoutError()
        return "ok"

    assert await with_retry(f, attempts=3, base_delay=0, retry_on=(TimeoutError,)) == "ok"
    assert calls["n"] == 3


async def test_with_retry_reraises_after_exhausted():
    async def f():
        raise TimeoutError()

    with pytest.raises(TimeoutError):
        await with_retry(f, attempts=2, base_delay=0, retry_on=(TimeoutError,))


async def test_with_retry_does_not_retry_other_exceptions():
    calls = {"n": 0}

    async def f():
        calls["n"] += 1
        raise ValueError()

    with pytest.raises(ValueError):
        await with_retry(f, attempts=3, base_delay=0, retry_on=(TimeoutError,))
    assert calls["n"] == 1


async def test_with_retry_exponential_backoff(monkeypatch):
    delays = []

    async def fake_sleep(d):
        delays.append(d)

    monkeypatch.setattr("domain_sweep.ratelimit.asyncio.sleep", fake_sleep)

    async def f():
        raise TimeoutError()

    with pytest.raises(TimeoutError):
        await with_retry(f, attempts=3, base_delay=0.5, retry_on=(TimeoutError,))
    assert delays == [0.5, 1.0]


async def test_host_limiter_caps_concurrency_per_key():
    limiter = HostLimiter(rate=1000, concurrency=2)
    running = 0
    peak = 0

    async def job():
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        running -= 1
        return 1

    results = await asyncio.gather(*(limiter.run("a", job) for _ in range(6)))
    assert results == [1] * 6
    assert peak == 2
