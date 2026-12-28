"""Per-host Circuit Breaker (NFR-R2): opens for cooldown after N consecutive failures."""

from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass(slots=True)
class _HostState:
    failures: int = 0
    open_until: float = 0.0


class CircuitBreaker:
    """Tracks per-host consecutive errors and temporarily short-circuits failing hosts."""

    def __init__(self, failure_threshold: int = 5, reset_timeout: float = 60.0) -> None:
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self._hosts: dict[str, _HostState] = {}

    def is_open(self, host: str) -> bool:
        state = self._hosts.get(host)
        if state is None:
            return False
        if state.open_until > 0.0:
            if time.monotonic() < state.open_until:
                return True
            # Half-open reset
            state.open_until = 0.0
            state.failures = 0
        return False

    def record_success(self, host: str) -> None:
        state = self._hosts.get(host)
        if state is not None:
            state.failures = 0
            state.open_until = 0.0

    def record_failure(self, host: str) -> bool:
        """Record a failure for `host`. Returns True if the breaker just tripped open."""
        state = self._hosts.setdefault(host, _HostState())
        state.failures += 1
        if state.failures >= self.failure_threshold:
            state.open_until = time.monotonic() + self.reset_timeout
            return True
        return False

    def reset(self, host: str | None = None) -> None:
        if host is None:
            self._hosts.clear()
        else:
            self._hosts.pop(host, None)
