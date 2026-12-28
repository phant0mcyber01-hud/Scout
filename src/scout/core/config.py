"""Configuration management with Pydantic v2, YAML loading, profiles, and env interpolation."""

from __future__ import annotations

import os
import re
import warnings
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

from scout.core.errors import ConfigError
from scout.core.security import mask_secret

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DEFAULT_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "timeout": 5.0,
        "max_concurrency": 20,
        "max_concurrency_per_host": 4,
        "retries": 1,
        "delay_min": 0.0,
        "delay_max": 0.0,
        "sites_limit": 150,
    },
    "standard": {
        "timeout": 7.0,
        "max_concurrency": 30,
        "max_concurrency_per_host": 4,
        "retries": 2,
        "delay_min": 0.0,
        "delay_max": 0.05,
        "sites_limit": 400,
    },
    "deep": {
        "timeout": 10.0,
        "max_concurrency": 50,
        "max_concurrency_per_host": 6,
        "retries": 3,
        "delay_min": 0.0,
        "delay_max": 0.1,
        "sites_limit": 800,
    },
    "stealth": {
        "timeout": 12.0,
        "max_concurrency": 8,
        "max_concurrency_per_host": 2,
        "retries": 3,
        "delay_min": 0.3,
        "delay_max": 1.2,
        "sites_limit": 200,
    },
}


class AppConfig(BaseModel):
    locale: str = "ru"
    profile: str = "standard"
    out_dir: str = "./output"
    log_level: str = "INFO"
    log_dir: str = "./logs"
    redact_logs: bool = False


class ProxyConfig(BaseModel):
    enabled: bool = False
    url: str | None = None
    list_file: str | None = None
    health_check_url: str = "https://api.ipify.org?format=json"
    health_check_interval: int = 300


class NetConfig(BaseModel):
    timeout: float = 7.0
    retries: int = 3
    backoff_base: float = 0.5
    max_concurrency: int = 30
    max_concurrency_per_host: int = 4
    delay_min: float = 0.0
    delay_max: float = 0.05
    user_agent_rotation: bool = True
    verify_tls: bool = True
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)


class CacheConfig(BaseModel):
    enabled: bool = True
    path: str = "./cache/scout.sqlite"
    ttl_seconds: int = 86400


class SecretsConfig(BaseModel):
    hibp_api_key: str = ""
    shodan_api_key: str = ""
    virustotal_api_key: str = ""
    urlscan_api_key: str = ""
    numverify_api_key: str = ""

    def get_key(self, name: str) -> str:
        """Retrieve a secret by logical name (from config, env, or optional keyring)."""
        attr = name if name.endswith("_api_key") else f"{name}_api_key"
        val = getattr(self, attr, "") or os.getenv(attr.upper(), "")
        if val:
            return val
        try:
            import keyring

            stored = keyring.get_password("scout-osint", attr)
            if stored:
                return str(stored)
        except Exception:
            pass
        return ""

    def masked_dict(self) -> dict[str, str]:
        return {
            "hibp_api_key": mask_secret(self.get_key("hibp")),
            "shodan_api_key": mask_secret(self.get_key("shodan")),
            "virustotal_api_key": mask_secret(self.get_key("virustotal")),
            "urlscan_api_key": mask_secret(self.get_key("urlscan")),
            "numverify_api_key": mask_secret(self.get_key("numverify")),
        }


class UsernameModuleConfig(BaseModel):
    sites_file: str | None = None
    sites_limit: int = 400


class EmailModuleConfig(BaseModel):
    services_file: str | None = None
    enable_hibp: bool = True
    local_dump_path: str | None = None


class DomainModuleConfig(BaseModel):
    enable_ct: bool = True
    subdomain_wordlist: str | None = None


class ModulesConfig(BaseModel):
    username: UsernameModuleConfig = Field(default_factory=UsernameModuleConfig)
    email: EmailModuleConfig = Field(default_factory=EmailModuleConfig)
    domain: DomainModuleConfig = Field(default_factory=DomainModuleConfig)
    disabled: list[str] = Field(default_factory=list)


class EthicsConfig(BaseModel):
    disclaimer: str = (
        "Данные собраны из открытых источников. "
        "Используйте ответственно и исключительно в рамках закона."
    )
    require_ack: bool = False


class ScoutConfig(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    net: NetConfig = Field(default_factory=NetConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    modules: ModulesConfig = Field(default_factory=ModulesConfig)
    ethics: EthicsConfig = Field(default_factory=EthicsConfig)

    def apply_profile(self, profile_name: str) -> ScoutConfig:
        """Return a copy of the config with profile overrides applied."""
        profile = DEFAULT_PROFILES.get(profile_name)
        if profile is None:
            valid = ", ".join(sorted(DEFAULT_PROFILES))
            raise ConfigError(f"Unknown profile '{profile_name}'. Valid profiles: {valid}")
        updated = self.model_copy(deep=True)
        updated.app.profile = profile_name
        updated.net.timeout = float(profile["timeout"])
        updated.net.max_concurrency = int(profile["max_concurrency"])
        updated.net.max_concurrency_per_host = int(profile["max_concurrency_per_host"])
        updated.net.retries = int(profile["retries"])
        updated.net.delay_min = float(profile["delay_min"])
        updated.net.delay_max = float(profile["delay_max"])
        updated.modules.username.sites_limit = int(profile["sites_limit"])
        return updated

    def safe_dump(self) -> dict[str, Any]:
        """Serialize configuration with all secrets masked."""
        data = self.model_dump()
        data["secrets"] = self.secrets.masked_dict()
        return data


def _interpolate_env(obj: Any) -> Any:
    if isinstance(obj, str):
        return _ENV_VAR_RE.sub(lambda m: os.getenv(m.group(1), ""), obj)
    if isinstance(obj, dict):
        return {k: _interpolate_env(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_interpolate_env(v) for v in obj]
    return obj


def check_dotenv_gitignore(root: Path | None = None) -> bool:
    """Warn if .env exists in root but is not listed in .gitignore (NFR-S2)."""
    base = root or Path.cwd()
    env_file = base / ".env"
    if not env_file.exists():
        return True
    gitignore = base / ".gitignore"
    if not gitignore.exists():
        warnings.warn(
            ".env file found without a .gitignore — ensure secrets are never committed.",
            stacklevel=2,
        )
        return False
    lines = [line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()]
    if ".env" not in lines and "*.env" not in lines:
        warnings.warn(
            ".env is not listed in .gitignore — add '.env' to prevent accidental secret leaks.",
            stacklevel=2,
        )
        return False
    return True


def load_config(config_path: str | Path | None = None, profile: str | None = None) -> ScoutConfig:
    """Load Scout configuration from YAML + .env + environment variables."""
    load_dotenv(override=False)
    check_dotenv_gitignore()

    raw: dict[str, Any] = {}
    candidate_paths: list[Path] = []
    if config_path:
        candidate_paths.append(Path(config_path))
    else:
        env_cfg = os.getenv("SCOUT_CONFIG")
        if env_cfg:
            candidate_paths.append(Path(env_cfg))
        candidate_paths.append(Path.cwd() / "config" / "config.yaml")
        candidate_paths.append(Path.cwd() / "scout.yaml")

    for path in candidate_paths:
        if path.exists() and path.is_file():
            try:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if not isinstance(loaded, dict):
                    raise ConfigError(f"Config file '{path}' must contain a YAML mapping.")
                raw = _interpolate_env(loaded)
            except yaml.YAMLError as exc:
                raise ConfigError(f"Failed to parse YAML config '{path}': {exc}") from exc
            break

    # Populate secrets from environment if not already specified in YAML
    secrets_section = raw.setdefault("secrets", {})
    for key_name in (
        "hibp_api_key",
        "shodan_api_key",
        "virustotal_api_key",
        "urlscan_api_key",
        "numverify_api_key",
    ):
        if not secrets_section.get(key_name):
            secrets_section[key_name] = os.getenv(key_name.upper(), "")

    try:
        cfg = ScoutConfig.model_validate(raw)
    except Exception as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc

    # Apply profile overrides if explicitly requested, or if YAML didn't customize `net`
    if profile is not None:
        cfg = cfg.apply_profile(profile)
    elif "net" not in raw and cfg.app.profile in DEFAULT_PROFILES:
        cfg = cfg.apply_profile(cfg.app.profile)

    return cfg
