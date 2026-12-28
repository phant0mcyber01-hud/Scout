"""Unit and property-based tests for core security, config, and plugin registry."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from scout.core.config import ScoutConfig, load_config
from scout.core.errors import ConfigError, PluginError, SecurityError, ValidationError
from scout.core.models import ModuleResult
from scout.core.registry import PluginRegistry
from scout.core.security import (
    mask_secret,
    sanitize_path,
    validate_domain,
    validate_email,
    validate_url_ssrf,
    validate_username,
)
from scout.sdk.base import BaseModule, Context


def test_validate_username_valid_and_invalid() -> None:
    assert validate_username("  john_doe-99  ") == "john_doe-99"
    with pytest.raises(ValidationError):
        validate_username("bad user/name")
    with pytest.raises(SecurityError):
        validate_username("john..doe")


def test_validate_email_normalizes() -> None:
    assert validate_email("  Alice.Smith@Example.COM ") == "alice.smith@example.com"
    with pytest.raises(ValidationError):
        validate_email("not-an-email")


def test_validate_domain_and_ssrf_block() -> None:
    assert validate_domain("https://Example.COM/path") == "example.com"
    with pytest.raises(SecurityError):
        validate_domain("localhost")
    with pytest.raises(SecurityError):
        validate_url_ssrf("file:///etc/passwd")
    with pytest.raises(SecurityError):
        validate_url_ssrf("http://127.0.0.1/admin")
    with pytest.raises(SecurityError):
        validate_url_ssrf("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SecurityError):
        validate_url_ssrf("http://10.0.0.1/")
    assert validate_url_ssrf("https://example.com/ok") == "https://example.com/ok"


def test_sanitize_path_blocks_traversal(tmp_path: Path) -> None:
    safe = tmp_path / "a.txt"
    safe.write_text("ok", encoding="utf-8")
    assert sanitize_path(safe, base_dir=tmp_path, must_exist=True) == safe.resolve()
    with pytest.raises(SecurityError):
        sanitize_path(tmp_path / ".." / "outside.txt", base_dir=tmp_path)


def test_mask_secret() -> None:
    assert mask_secret("") == ""
    assert mask_secret("abc") == "***"
    assert mask_secret("sk_live_1234567890").startswith("sk")
    assert mask_secret("sk_live_1234567890").endswith("90")
    assert "123456" not in mask_secret("sk_live_1234567890")


def test_config_profiles_and_safe_dump(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("app:\n  profile: quick\nsecrets:\n  hibp_api_key: secret_123456\n", encoding="utf-8")
    cfg = load_config(config_path=cfg_file)
    assert cfg.app.profile == "quick"
    assert cfg.net.timeout == 5.0
    dumped = cfg.safe_dump()
    assert dumped["secrets"]["hibp_api_key"] != "secret_123456"

    with pytest.raises(ConfigError):
        ScoutConfig().apply_profile("nonexistent")


def test_plugin_registry_discovery_and_semver() -> None:
    reg = PluginRegistry(core_api_version="1.0.0")
    count = reg.discover()
    assert count >= 5
    names = {p["name"] for p in reg.list_all()}
    assert {"username", "email", "phone", "domain", "image"}.issubset(names)

    class IncompatiblePlugin(BaseModule):
        name = "future_plugin"
        version = "2.0.0"
        api_version = ">=2.0,<3.0"
        inputs = {"username"}

        async def run(self, query: str, ctx: Context) -> ModuleResult:
            return ModuleResult(module=self.name, query=query)

    with pytest.raises(PluginError):
        reg.register(IncompatiblePlugin())


@given(st.from_regex(r"[A-Za-z0-9][A-Za-z0-9_-]{0,20}", fullmatch=True))
def test_hypothesis_valid_usernames(nick: str) -> None:
    assert validate_username(nick) == nick


@given(st.emails())
def test_hypothesis_emails_never_crash(addr: str) -> None:
    try:
        normalized = validate_email(addr)
        assert "@" in normalized
        assert normalized == normalized.lower()
    except ValidationError:
        # Strict RFC 5322 subset rejects exotic quoted/IP-literal addresses cleanly
        pass
