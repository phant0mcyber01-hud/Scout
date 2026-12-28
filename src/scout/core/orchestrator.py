"""Core Orchestrator: Job -> Plan -> Dispatch -> Collect -> Aggregate -> Report."""

from __future__ import annotations

import asyncio
import hashlib
import json
import platform
import time
from typing import Any

from scout import __version__
from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import ScoutConfig
from scout.core.logging import get_logger, trace_id_var
from scout.core.models import (
    InputType,
    JobSpec,
    JobState,
    ModuleResult,
    ModuleStatus,
    QueryItem,
    Report,
    ReportMeta,
    RunMetrics,
)
from scout.core.registry import PluginRegistry
from scout.core.security import sanitize_path, validate_domain, validate_email, validate_username
from scout.net.client import ScoutHttpClient
from scout.sdk.base import BaseModule, Context, ProgressCallback
from scout.sdk.helpers import make_cache_key

logger = get_logger("orchestrator")


def _normalize_query_for_cache(item: QueryItem) -> str:
    """Normalize equivalent queries so cache lookups are case/format-consistent."""
    raw = item.value.strip()
    try:
        if item.type == InputType.EMAIL:
            return validate_email(raw)
        if item.type == InputType.DOMAIN:
            return validate_domain(raw)
        if item.type == InputType.USERNAME:
            return validate_username(raw)
        if item.type == InputType.PHONE:
            import phonenumbers

            region = str(item.options.get("region") or "").upper() or None
            parsed = phonenumbers.parse(raw, region)
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        if item.type == InputType.IMAGE:
            return str(sanitize_path(raw))
    except Exception:
        pass
    return raw


class Orchestrator:
    """Plans and executes OSINT jobs across registered plugins with caching & isolation."""

    def __init__(
        self,
        config: ScoutConfig,
        registry: PluginRegistry | None = None,
        cache: SQLiteCache | None = None,
        http_client: ScoutHttpClient | None = None,
    ) -> None:
        self.config = config
        self.registry = registry or PluginRegistry()
        if not self.registry.list_all():
            self.registry.discover(disabled=config.modules.disabled)
        self.cache = cache
        if self.cache is None and config.cache.enabled:
            self.cache = SQLiteCache(config.cache.path, default_ttl=config.cache.ttl_seconds)
        self._external_http = http_client
        self._active_tasks: dict[str, asyncio.Task[Report]] = {}

    def build_plan(self, spec: JobSpec) -> list[tuple[QueryItem, BaseModule]]:
        """Resolve which (query, module) pairs will be executed for a JobSpec."""
        plan: list[tuple[QueryItem, BaseModule]] = []
        for item in spec.queries:
            modules = self.registry.resolve_for_input(item.type.value, spec.modules)
            for mod in modules:
                plan.append((item, mod))
        return plan

    async def execute(
        self,
        spec: JobSpec,
        progress_cb: ProgressCallback | None = None,
    ) -> Report:
        """Run a JobSpec asynchronously and return a signed Report."""
        token = trace_id_var.set(spec.job_id)
        start = time.perf_counter()
        metrics = RunMetrics()
        if spec.profile != self.config.app.profile:
            effective_cfg = self.config.apply_profile(spec.profile)
        else:
            effective_cfg = self.config.model_copy(deep=True)

        plan = self.build_plan(spec)
        logger.info("Starting job %s with %d planned tasks (profile=%s)", spec.job_id, len(plan), spec.profile)

        if spec.dry_run:
            dry_results = [
                ModuleResult(
                    module=mod.name,
                    version=mod.version,
                    query=item.value,
                    query_type=item.type.value,
                    status=ModuleStatus.SKIPPED,
                    summary={"reason": "dry_run", "planned": True},
                )
                for item, mod in plan
            ]
            report = self._assemble_report(spec, dry_results, metrics, start)
            trace_id_var.reset(token)
            return report

        owns_http = self._external_http is None
        http = self._external_http or ScoutHttpClient(effective_cfg.net, metrics=metrics)
        if owns_http:
            await http.start()

        try:
            coros = [
                self._run_single(
                    item=item,
                    mod=mod,
                    spec=spec,
                    cfg=effective_cfg,
                    http=http,
                    metrics=metrics,
                    progress_cb=progress_cb,
                )
                for item, mod in plan
            ]
            raw_results = await asyncio.gather(*coros, return_exceptions=True)

            results: list[ModuleResult] = []
            for (item, mod), raw in zip(plan, raw_results, strict=True):
                if isinstance(raw, asyncio.CancelledError):
                    raise raw
                if isinstance(raw, BaseException):
                    logger.error("Module '%s' raised unhandled error: %s", mod.name, raw)
                    results.append(
                        ModuleResult(
                            module=mod.name,
                            version=mod.version,
                            query=item.value,
                            query_type=item.type.value,
                            status=ModuleStatus.ERROR,
                            errors=[str(raw)],
                        )
                    )
                else:
                    results.append(raw)

            report = self._assemble_report(spec, results, metrics, start)
            if spec.redact_fields:
                from scout.report.redactor import redact_report

                report = redact_report(report, spec.redact_fields)
            if self.cache is not None:
                status = self._derive_job_status(results)
                self.cache.save_job(
                    job_id=report.job_id,
                    created_at=report.created_at,
                    profile=report.profile,
                    status=status.value,
                    queries=report.queries,
                    report_json=report.model_dump_json(),
                    duration_ms=report.meta.duration_ms,
                )
            return report
        finally:
            if owns_http:
                await http.close()
            trace_id_var.reset(token)

    async def _run_single(
        self,
        *,
        item: QueryItem,
        mod: BaseModule,
        spec: JobSpec,
        cfg: ScoutConfig,
        http: ScoutHttpClient,
        metrics: RunMetrics,
        progress_cb: ProgressCallback | None,
    ) -> ModuleResult:
        norm_val = _normalize_query_for_cache(item)
        extra = json.dumps(item.options, sort_keys=True, default=str) if item.options else ""
        cache_key = make_cache_key(
            mod.name,
            f"{item.type.value}:{norm_val}",
            f"v{mod.version}:{spec.profile}:{extra}",
        )

        if spec.use_cache and self.cache is not None:
            cached_data = self.cache.get(cache_key)
            if cached_data is not None:
                metrics.cache_hits += 1
                res = ModuleResult.model_validate(cached_data)
                res.cached = True
                if progress_cb:
                    progress_cb(f"{mod.name}:{norm_val}", 1, 1, "cached")
                return res
            metrics.cache_misses += 1

        ctx = Context(
            http=http,
            cache=self.cache if spec.use_cache else None,
            logger=get_logger(f"module.{mod.name}"),
            config=cfg,
            job_id=spec.job_id,
            target=norm_val,
            profile=spec.profile,
            use_cache=spec.use_cache,
            cache_ttl=spec.cache_ttl,
            metrics=metrics,
            progress_cb=progress_cb,
            options=dict(item.options),
        )

        mod_start = time.perf_counter()
        res = await mod.run(item.value, ctx)
        res.version = mod.version
        res.query_type = item.type.value
        if res.duration_ms == 0:
            res.duration_ms = int((time.perf_counter() - mod_start) * 1000)

        if spec.use_cache and self.cache is not None and res.status != ModuleStatus.ERROR:
            self.cache.set(cache_key, res.model_dump(mode="json"), ttl=spec.cache_ttl)

        return res

    def _assemble_report(
        self,
        spec: JobSpec,
        results: list[ModuleResult],
        metrics: RunMetrics,
        start_time: float,
    ) -> Report:
        elapsed_ms = int((time.perf_counter() - start_time) * 1000)
        metrics.duration_ms = elapsed_ms
        meta = ReportMeta(
            tool_version=__version__,
            python=platform.python_version(),
            os=f"{platform.system()}-{platform.release()}",
            duration_ms=elapsed_ms,
            metrics=metrics,
            redacted_fields=list(spec.redact_fields),
        )
        report = Report(
            job_id=spec.job_id,
            profile=spec.profile,
            purpose=spec.purpose,
            queries=[{"type": q.type.value, "value": q.value} for q in spec.queries],
            modules=results,
            meta=meta,
            disclaimer=self.config.ethics.disclaimer,
        )
        report.meta.content_sha256 = compute_report_sha256(report)
        return report

    @staticmethod
    def _derive_job_status(results: list[ModuleResult]) -> JobState:
        if not results:
            return JobState.COMPLETED
        statuses = {r.status for r in results}
        if statuses == {ModuleStatus.ERROR}:
            return JobState.FAILED
        if ModuleStatus.ERROR in statuses or ModuleStatus.PARTIAL in statuses:
            return JobState.PARTIAL
        return JobState.COMPLETED

    def submit_background(
        self,
        spec: JobSpec,
        progress_cb: ProgressCallback | None = None,
    ) -> asyncio.Task[Report]:
        """Schedule a job as a cancellable asyncio.Task (FR-08)."""
        task = asyncio.create_task(self.execute(spec, progress_cb=progress_cb), name=f"job-{spec.job_id}")
        self._active_tasks[spec.job_id] = task
        task.add_done_callback(lambda _: self._active_tasks.pop(spec.job_id, None))
        return task

    def cancel(self, job_id: str) -> bool:
        """Cancel a running background job by ID."""
        task = self._active_tasks.get(job_id)
        if task is not None and not task.done():
            task.cancel()
            return True
        return False


def compute_report_sha256(report: Report) -> str:
    """Compute a deterministic SHA-256 integrity hash over report content (FR-65)."""
    payload: dict[str, Any] = report.model_dump(mode="json")
    payload.get("meta", {}).pop("content_sha256", None)
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
