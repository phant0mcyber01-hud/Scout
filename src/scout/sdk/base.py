"""Plugin SDK base classes and execution context."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, Field

from scout.core.models import ModuleResult, RunMetrics

if TYPE_CHECKING:
    from scout.cache.sqlite_cache import SQLiteCache
    from scout.core.config import ScoutConfig
    from scout.net.client import ScoutHttpClient


class PluginManifest(BaseModel):
    """Schema for plugin.yaml manifests."""

    name: str
    version: str = "1.0.0"
    api_version: str = ">=1.0,<2.0"
    description: str = ""
    inputs: list[str] = Field(default_factory=list)
    requires_keys: list[str] = Field(default_factory=list)
    profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)


ProgressCallback = Callable[[str, int, int, str], None]


@dataclass(slots=True)
class Context:
    """Execution context injected into every module's `run()` method."""

    http: ScoutHttpClient
    cache: SQLiteCache | None
    logger: logging.Logger
    config: ScoutConfig
    job_id: str
    target: str = ""
    profile: str = "standard"
    use_cache: bool = True
    cache_ttl: int | None = None
    metrics: RunMetrics = field(default_factory=RunMetrics)
    progress_cb: ProgressCallback | None = None
    options: dict[str, Any] = field(default_factory=dict)

    def get_secret(self, name: str) -> str:
        return self.config.secrets.get_key(name)

    def report_progress(self, module: str, completed: int, total: int, message: str = "") -> None:
        if self.progress_cb is not None:
            label = f"{module}:{self.target}" if self.target else module
            self.progress_cb(label, completed, total, message)


class BaseModule(ABC):
    """Abstract base class for all Scout OSINT plugins."""

    name: str = ""
    version: str = "1.0.0"
    api_version: str = ">=1.0,<2.0"
    description: str = ""
    inputs: set[str] = set()
    priority: int = 100
    requires_keys: list[str] = []

    @abstractmethod
    async def run(self, query: str, ctx: Context) -> ModuleResult:
        """Execute the OSINT check for a single query."""

    def manifest(self) -> PluginManifest:
        """Return plugin metadata, reading adjacent plugin.yaml if present."""
        module_file = getattr(self, "_manifest_path", None)
        if module_file is not None and Path(module_file).exists():
            raw = yaml.safe_load(Path(module_file).read_text(encoding="utf-8")) or {}
            return PluginManifest.model_validate(raw)
        return PluginManifest(
            name=self.name,
            version=self.version,
            api_version=self.api_version,
            description=self.description,
            inputs=sorted(self.inputs),
            requires_keys=list(self.requires_keys),
        )
