"""Unit tests for SQLiteCache, CircuitBreaker, UA rotator, and ScoutHttpClient."""

from __future__ import annotations

import time

import httpx
import pytest
import respx

from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import NetConfig
from scout.core.errors import NetworkError, SecurityError
from scout.net.circuit import CircuitBreaker
from scout.net.client import ScoutHttpClient
from scout.net.ua import UserAgentRotator


def test_sqlite_cache_ttl_and_purge(tmp_cache: SQLiteCache) -> None:
    tmp_cache.set("k1", {"hello": "world"}, ttl=60)
    assert tmp_cache.get("k1") == {"hello": "world"}

    tmp_cache.set("k2", {"temp": True}, ttl=1)
    time.sleep(1.05)
    assert tmp_cache.get("k2") is None

    stats = tmp_cache.stats()
    assert stats["entries_active"] == 1

    removed = tmp_cache.purge()
    assert removed >= 1
    assert tmp_cache.get("k1") is None


def test_sqlite_cache_job_history(tmp_cache: SQLiteCache) -> None:
    tmp_cache.save_job(
        job_id="job-123",
        created_at="2026-12-28T10:00:00Z",
        profile="standard",
        status="completed",
        queries=[{"type": "username", "value": "alice"}],
        report_json='{"schema_version":"1.0"}',
        duration_ms=42,
    )
    jobs = tmp_cache.list_jobs()
    assert len(jobs) == 1
    assert jobs[0]["job_id"] == "job-123"
    fetched = tmp_cache.get_job("job-123")
    assert fetched is not None
    assert fetched["report"] == {"schema_version": "1.0"}


def test_circuit_breaker_trips_and_resets() -> None:
    cb = CircuitBreaker(failure_threshold=3, reset_timeout=0.1)
    assert not cb.is_open("example.com")
    assert not cb.record_failure("example.com")
    assert not cb.record_failure("example.com")
    assert cb.record_failure("example.com")
    assert cb.is_open("example.com")
    time.sleep(0.12)
    assert not cb.is_open("example.com")


def test_ua_rotator_has_at_least_50_agents() -> None:
    ua = UserAgentRotator(enabled=True)
    assert ua.count >= 50
    headers = ua.headers()
    assert "User-Agent" in headers
    assert "Accept-Language" in headers


@pytest.mark.asyncio
async def test_http_client_retries_and_ssrf_guard() -> None:
    cfg = NetConfig(timeout=3.0, retries=2, backoff_base=0.01)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get("https://example.com/flaky").mock(
            side_effect=[
                httpx.Response(503),
                httpx.Response(200, text="ok"),
            ]
        )
        async with ScoutHttpClient(cfg) as client:
            resp = await client.get("https://example.com/flaky")
            assert resp.status_code == 200
            assert resp.text == "ok"
            assert route.call_count == 2

            with pytest.raises(SecurityError):
                await client.get("http://127.0.0.1:8080/secret")

            # Redirect-based SSRF must also be blocked on the hop
            mock.get("https://example.com/evil-redirect").mock(
                return_value=httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/internal"})
            )
            with pytest.raises(SecurityError):
                await client.get("https://example.com/evil-redirect", follow_redirects=True)

            mock.get("https://example.com/down").mock(side_effect=httpx.ConnectTimeout("timeout"))
            with pytest.raises(NetworkError):
                await client.get("https://example.com/down", retries=0)


def test_make_async_resolver_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import dns.asyncresolver
    import dns.resolver

    from scout.net.dns_utils import make_async_resolver

    real_resolver = dns.asyncresolver.Resolver

    def _fake_resolver(*args: object, **kwargs: object) -> dns.asyncresolver.Resolver:
        if kwargs.get("configure", True) is not False:
            raise dns.resolver.NoResolverConfiguration("no resolv.conf")
        return real_resolver(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(dns.asyncresolver, "Resolver", _fake_resolver)
    resolver = make_async_resolver(lifetime=3.5)
    assert resolver.lifetime == 3.5
    assert "1.1.1.1" in resolver.nameservers
    assert "8.8.8.8" in resolver.nameservers
