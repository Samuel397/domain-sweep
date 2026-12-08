"""Async throttling primitives: token bucket, per-host limiter, retry."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


class TokenBucket:
    """Token bucket: `rate` tokens/second, holding at most `capacity` tokens."""

    def __init__(
        self,
        rate: float,
        capacity: int,
        *,
        _clock: Callable[[], float] | None = None,
        _sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        if rate <= 0 or capacity < 1:
            raise ValueError("rate must be > 0 and capacity >= 1")
        self._rate = rate
        self._capacity = capacity
        self._clock = _clock or time.monotonic
        self._sleep = _sleep or asyncio.sleep
        self._tokens = float(capacity)
        self._last = self._clock()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = self._clock()
        elapsed = max(0.0, now - self._last)
        self._last = now
        self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)

    async def acquire(self) -> None:
        # The lock serializes waiters so each one sleeps exactly its deficit.
        async with self._lock:
            self._refill()
            if self._tokens < 1:
                await self._sleep((1 - self._tokens) / self._rate)
                self._refill()
            self._tokens -= 1


class HostLimiter:
    """One token bucket and one semaphore per key (host)."""

    def __init__(self, rate: float, concurrency: int) -> None:
        self._rate = rate
        self._concurrency = concurrency
        self._buckets: dict[str, TokenBucket] = {}
        self._sems: dict[str, asyncio.Semaphore] = {}

    async def run(self, key: str, factory: Callable[[], Awaitable[T]]) -> T:
        if key not in self._buckets:
            self._buckets[key] = TokenBucket(self._rate, max(1, int(self._rate)))
            self._sems[key] = asyncio.Semaphore(self._concurrency)
        async with self._sems[key]:
            await self._buckets[key].acquire()
            return await factory()


async def with_retry(
    factory: Callable[[], Awaitable[T]],
    *,
    attempts: int,
    base_delay: float = 0.5,
    retry_on: tuple[type[Exception], ...],
) -> T:
    """Call `factory` up to `attempts` times with exponential backoff.

    Only exceptions in `retry_on` are retried; the last one is re-raised.
    """
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    for attempt in range(attempts):
        try:
            return await factory()
        except retry_on:
            if attempt == attempts - 1:
                raise
            delay = base_delay * (2**attempt)
            if delay > 0:
                await asyncio.sleep(delay)
    raise AssertionError("unreachable")
