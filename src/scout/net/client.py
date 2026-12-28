"""Resilient async HTTP client wrapping httpx with SSRF guard, retries, circuit breaker, and UA rotation."""

from __future__ import annotations

import asyncio
import random
from typing import Any
from urllib.parse import urlparse

import httpx

from scout.core.config import NetConfig
from scout.core.errors import NetworkError
from scout.core.models import RunMetrics
from scout.core.security import validate_url_ssrf
from scout.net.circuit import CircuitBreaker
from scout.net.proxy import ProxyPool
from scout.net.ratelimit import HostRateLimiter
from scout.net.ua import UserAgentRotator

_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})


async def _ssrf_event_hook(request: httpx.Request) -> None:
    """Validate every outgoing HTTP request (including redirect hops) against SSRF."""
    validate_url_ssrf(str(request.url))


class ScoutHttpClient:
    """High-performance async HTTP client with connection pooling, retries, and circuit breaker."""

    def __init__(
        self,
        config: NetConfig,
        metrics: RunMetrics | None = None,
        proxy_pool: ProxyPool | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.metrics = metrics if metrics is not None else RunMetrics()
        self.ua = UserAgentRotator(enabled=config.user_agent_rotation)
        self.circuit = CircuitBreaker(failure_threshold=5, reset_timeout=60.0)
        self.limiter = HostRateLimiter(
            max_concurrency=config.max_concurrency,
            max_per_host=config.max_concurrency_per_host,
            delay_min=config.delay_min,
            delay_max=config.delay_max,
        )
        if proxy_pool is not None:
            self.proxy_pool = proxy_pool
        elif config.proxy.enabled and config.proxy.url:
            self.proxy_pool = ProxyPool([config.proxy.url], config.proxy.health_check_url)
        elif config.proxy.enabled and config.proxy.list_file:
            self.proxy_pool = ProxyPool.from_file(
                config.proxy.list_file, config.proxy.health_check_url
            )
        else:
            self.proxy_pool = ProxyPool([])

        self._transport = transport
        self._clients: list[httpx.AsyncClient] = []
        self._client_idx = 0

    async def __aenter__(self) -> ScoutHttpClient:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _build_client(self, proxy: str | None) -> httpx.AsyncClient:
        limits = httpx.Limits(
            max_connections=max(20, self.config.max_concurrency * 2),
            max_keepalive_connections=max(10, self.config.max_concurrency),
        )
        kwargs: dict[str, Any] = {
            "http2": self._transport is None,
            "verify": self.config.verify_tls,
            "timeout": httpx.Timeout(self.config.timeout),
            "limits": limits,
            "follow_redirects": True,
            "event_hooks": {"request": [_ssrf_event_hook]},
        }
        if proxy:
            kwargs["proxy"] = proxy
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.AsyncClient(**kwargs)

    async def start(self) -> None:
        if self._clients:
            return
        if self.proxy_pool.enabled:
            count = min(self.proxy_pool.healthy_count, 10)
            for _ in range(max(1, count)):
                self._clients.append(self._build_client(self.proxy_pool.next_proxy()))
        else:
            self._clients.append(self._build_client(None))

    async def close(self) -> None:
        for client in self._clients:
            await client.aclose()
        self._clients.clear()

    def _pick_client(self) -> httpx.AsyncClient:
        client = self._clients[self._client_idx % len(self._clients)]
        self._client_idx += 1
        return client

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        follow_redirects: bool = True,
        retries: int | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send an HTTP request with SSRF validation, rate limiting, circuit breaker, and retries."""
        validate_url_ssrf(url)
        if not self._clients:
            await self.start()

        host = (urlparse(url).hostname or "").lower()
        if self.circuit.is_open(host):
            self.metrics.requests_failed += 1
            raise NetworkError(f"Circuit breaker open for host '{host}'.")

        req_headers = self.ua.headers()
        if headers:
            req_headers.update(headers)

        max_attempts = max(1, (self.config.retries if retries is None else retries) + 1)
        last_exc: Exception | None = None

        async with self.limiter.acquire(host):
            for attempt in range(max_attempts):
                self.metrics.requests_total += 1
                client = self._pick_client()
                try:
                    resp = await client.request(
                        method,
                        url,
                        headers=req_headers,
                        timeout=timeout if timeout is not None else self.config.timeout,
                        follow_redirects=follow_redirects,
                        **kwargs,
                    )
                    if resp.status_code in _RETRYABLE_STATUSES and attempt < max_attempts - 1:
                        backoff = self.config.backoff_base * (2**attempt) + random.uniform(0, 0.25)
                        await asyncio.sleep(backoff)
                        continue
                    if resp.status_code >= 500:
                        self.metrics.requests_failed += 1
                        self.circuit.record_failure(host)
                    else:
                        self.circuit.record_success(host)
                    return resp
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_exc = exc
                    self.metrics.requests_failed += 1
                    self.circuit.record_failure(host)
                    if attempt < max_attempts - 1:
                        backoff = self.config.backoff_base * (2**attempt) + random.uniform(0, 0.25)
                        await asyncio.sleep(backoff)
                    else:
                        raise NetworkError(f"Request to {url} failed: {exc}") from exc

        raise NetworkError(f"Request to {url} failed after {max_attempts} attempts: {last_exc}")

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)
