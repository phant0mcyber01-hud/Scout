"""Core Pydantic data models for jobs, module results, metrics, and reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class InputType(StrEnum):
    USERNAME = "username"
    EMAIL = "email"
    PHONE = "phone"
    DOMAIN = "domain"
    IMAGE = "image"
    FIO = "fio"


class ModuleStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    ERROR = "error"
    SKIPPED = "skipped"


class JobState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class QueryItem(BaseModel):
    """A single target identifier to investigate."""

    type: InputType
    value: str
    options: dict[str, Any] = Field(default_factory=dict)


class JobSpec(BaseModel):
    """Declarative specification of an investigation job."""

    job_id: str = Field(default_factory=lambda: str(uuid4()))
    queries: list[QueryItem]
    modules: list[str] | None = None
    profile: str = "standard"
    use_cache: bool = True
    cache_ttl: int | None = None
    redact_fields: list[str] = Field(default_factory=list)
    dry_run: bool = False
    purpose: str = "Authorized OSINT assessment"


class ModuleResult(BaseModel):
    """Standardized output returned by every Scout plugin."""

    module: str
    version: str = "1.0.0"
    query: str
    query_type: str = ""
    status: ModuleStatus = ModuleStatus.OK
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    duration_ms: int = 0
    cached: bool = False


class RunMetrics(BaseModel):
    """Operational metrics collected during a job run."""

    requests_total: int = 0
    requests_failed: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    duration_ms: int = 0


class ReportMeta(BaseModel):
    """Metadata attached to every generated report."""

    tool_name: str = "Scout"
    tool_version: str = "1.0.0"
    python: str
    os: str
    duration_ms: int
    content_sha256: str = ""
    metrics: RunMetrics = Field(default_factory=RunMetrics)
    redacted_fields: list[str] = Field(default_factory=list)


class Report(BaseModel):
    """Schema-versioned OSINT report (v1.0)."""

    schema_version: str = "1.0"
    job_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    profile: str = "standard"
    purpose: str = "Authorized OSINT assessment"
    queries: list[dict[str, str]] = Field(default_factory=list)
    modules: list[ModuleResult] = Field(default_factory=list)
    meta: ReportMeta
    disclaimer: str
