"""Proxy pool management with HTTP/SOCKS5 support and async health checking (FR-16)."""

from __future__ import annotations

import itertools
from pathlib import Path

import httpx


class ProxyPool:
    """Manages a list of HTTP/SOCKS5 proxies with round-robin selection and health checks."""

    def __init__(
        self,
        proxies: list[str] | None = None,
        health_check_url: str = "https://api.ipify.org?format=json",
    ) -> None:
        self._all_proxies: list[str] = [p.strip() for p in (proxies or []) if p.strip()]
        self._healthy: list[str] = list(self._all_proxies)
        self._health_check_url = health_check_url
        self._cycle = itertools.cycle(self._healthy) if self._healthy else None

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        health_check_url: str = "https://api.ipify.org?format=json",
    ) -> ProxyPool:
        p = Path(path)
        if not p.exists():
            return cls([], health_check_url=health_check_url)
        lines = [
            line.strip()
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        return cls(lines, health_check_url=health_check_url)

    @property
    def enabled(self) -> bool:
        return bool(self._healthy)

    @property
    def healthy_count(self) -> int:
        return len(self._healthy)

    def next_proxy(self) -> str | None:
        if self._cycle is None or not self._healthy:
            return None
        return next(self._cycle)

    async def health_check(self, timeout: float = 5.0) -> list[str]:
        """Probe all configured proxies and keep only responsive ones."""
        healthy: list[str] = []
        for proxy_url in self._all_proxies:
            try:
                async with httpx.AsyncClient(proxy=proxy_url, timeout=timeout) as client:
                    resp = await client.get(self._health_check_url)
                    if resp.status_code < 400:
                        healthy.append(proxy_url)
            except Exception:
                continue
        self._healthy = healthy
        self._cycle = itertools.cycle(self._healthy) if self._healthy else None
        return list(self._healthy)
