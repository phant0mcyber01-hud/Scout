"""Helper utilities for Scout plugin authors."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


def make_cache_key(module: str, query: str, extra: str = "") -> str:
    """Create a deterministic SHA-256 cache key for a module query."""
    payload = f"{module}:{query}:{extra}".encode()
    return f"{module}:{hashlib.sha256(payload).hexdigest()}"


async def timed_async(fn: Callable[[], Awaitable[T]]) -> tuple[T, int]:
    """Execute an async callable and return (result, duration_ms)."""
    start = time.perf_counter()
    res = await fn()
    elapsed_ms = int((time.perf_counter() - start) * 1000)
    return res, elapsed_ms
