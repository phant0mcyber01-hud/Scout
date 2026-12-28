"""Async concurrency and per-host rate limiting (FR-14)."""

from __future__ import annotations

import asyncio
import random
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class HostRateLimiter:
    """Enforces global and per-host concurrency semaphores plus optional stealth jitter."""

    def __init__(
        self,
        max_concurrency: int = 30,
        max_per_host: int = 4,
        delay_min: float = 0.0,
        delay_max: float = 0.0,
    ) -> None:
        self._global_sem = asyncio.Semaphore(max(1, max_concurrency))
        self._max_per_host = max(1, max_per_host)
        self._host_sems: dict[str, asyncio.Semaphore] = {}
        self._delay_min = max(0.0, delay_min)
        self._delay_max = max(self._delay_min, delay_max)

    def _get_host_sem(self, host: str) -> asyncio.Semaphore:
        sem = self._host_sems.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self._max_per_host)
            self._host_sems[host] = sem
        return sem

    @asynccontextmanager
    async def acquire(self, host: str) -> AsyncIterator[None]:
        host_sem = self._get_host_sem(host)
        async with self._global_sem, host_sem:
            if self._delay_max > 0.0:
                await asyncio.sleep(random.uniform(self._delay_min, self._delay_max))
            yield
