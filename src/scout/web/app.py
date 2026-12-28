"""FastAPI + Jinja2 + HTMX local Web-UI & REST API (§6)."""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from scout import __version__
from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import DEFAULT_PROFILES, ScoutConfig, load_config
from scout.core.models import InputType, JobSpec, JobState, QueryItem, Report
from scout.core.orchestrator import Orchestrator
from scout.core.registry import PluginRegistry
from scout.report.exporters import render_csv, render_html, render_json, render_markdown

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


@dataclass
class _JobRuntime:
    spec: JobSpec
    state: JobState = JobState.PENDING
    progress: list[dict[str, Any]] = field(default_factory=list)
    report: Report | None = None
    error: str | None = None
    subscribers: list[asyncio.Queue[dict[str, Any]]] = field(default_factory=list)

    def broadcast(self, evt: dict[str, Any]) -> None:
        for q in list(self.subscribers):
            q.put_nowait(evt)


class CreateJobRequest(BaseModel):
    queries: list[QueryItem]
    profile: str = "standard"
    modules: list[str] | None = None
    use_cache: bool = True
    redact_fields: list[str] = []


def create_app(
    config: ScoutConfig | None = None,
    auth_token: str | None = None,
) -> FastAPI:
    cfg = config or load_config()
    app = FastAPI(
        title="Scout OSINT API",
        version=__version__,
        description="Local Web-UI and REST API for the Scout OSINT framework.",
    )
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    cache = SQLiteCache(cfg.cache.path, default_ttl=cfg.cache.ttl_seconds)
    registry = PluginRegistry()
    registry.discover(disabled=cfg.modules.disabled)
    orchestrator = Orchestrator(cfg, registry=registry, cache=cache)
    jobs: dict[str, _JobRuntime] = {}
    csrf_secret = secrets.token_urlsafe(24)

    @app.middleware("http")
    async def security_headers_and_auth(request: Request, call_next: Any) -> Response:
        if auth_token:
            supplied = request.headers.get("X-Scout-Token") or request.query_params.get("token") or ""
            if not secrets.compare_digest(supplied, auth_token):
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self' https://unpkg.com; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com; "
            "img-src 'self' data:;"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def _start_job(spec: JobSpec) -> _JobRuntime:
        rt = _JobRuntime(spec=spec, state=JobState.RUNNING)
        jobs[spec.job_id] = rt

        def _on_progress(mod: str, done: int, total: int, msg: str) -> None:
            evt = {"type": "progress", "module": mod, "done": done, "total": total, "message": msg}
            rt.progress.append(evt)
            rt.broadcast(evt)

        async def _runner() -> None:
            try:
                rep = await orchestrator.execute(spec, progress_cb=_on_progress)
                rt.report = rep
                rt.state = Orchestrator._derive_job_status(rep.modules)
                rt.broadcast({"type": "done", "status": rt.state.value})
            except asyncio.CancelledError:
                rt.state = JobState.CANCELLED
                rt.broadcast({"type": "done", "status": "cancelled"})
            except Exception as exc:
                rt.state = JobState.FAILED
                rt.error = str(exc)
                rt.broadcast({"type": "done", "status": "failed", "error": str(exc)})

        task = asyncio.create_task(_runner(), name=f"web-job-{spec.job_id}")
        orchestrator._active_tasks[spec.job_id] = task  # type: ignore[assignment]
        return rt

    # --- REST API v1 ---

    @app.post("/api/v1/jobs")
    async def api_create_job(body: CreateJobRequest) -> dict[str, Any]:
        if not body.queries:
            raise HTTPException(status_code=400, detail="At least one query is required.")
        if body.profile not in DEFAULT_PROFILES:
            raise HTTPException(status_code=400, detail=f"Invalid profile: {body.profile}")
        spec = JobSpec(
            queries=body.queries,
            modules=body.modules,
            profile=body.profile,
            use_cache=body.use_cache,
            redact_fields=body.redact_fields,
        )
        rt = _start_job(spec)
        return {"job_id": spec.job_id, "status": rt.state.value}

    @app.get("/api/v1/jobs")
    async def api_list_jobs() -> list[dict[str, Any]]:
        history = cache.list_jobs(limit=50)
        seen = {h["job_id"] for h in history}
        active = [
            {
                "job_id": jid,
                "created_at": "",
                "profile": rt.spec.profile,
                "status": rt.state.value,
                "queries": [{"type": q.type.value, "value": q.value} for q in rt.spec.queries],
                "duration_ms": rt.report.meta.duration_ms if rt.report else 0,
            }
            for jid, rt in jobs.items()
            if jid not in seen
        ]
        return active + history

    @app.get("/api/v1/jobs/{job_id}")
    async def api_get_job(job_id: str) -> dict[str, Any]:
        rt = jobs.get(job_id)
        if rt is not None:
            return {
                "job_id": job_id,
                "status": rt.state.value,
                "error": rt.error,
                "report": rt.report.model_dump(mode="json") if rt.report else None,
            }
        stored = cache.get_job(job_id)
        if stored is not None:
            return stored
        raise HTTPException(status_code=404, detail="Job not found")

    @app.post("/api/v1/jobs/{job_id}/cancel")
    async def api_cancel_job(job_id: str) -> dict[str, Any]:
        cancelled = orchestrator.cancel(job_id)
        return {"job_id": job_id, "cancelled": cancelled}

    @app.get("/api/v1/jobs/{job_id}/events")
    async def api_job_events(job_id: str) -> StreamingResponse:
        rt = jobs.get(job_id)

        async def _stream() -> AsyncIterator[str]:
            if rt is None:
                yield f"data: {json.dumps({'type': 'done', 'status': 'completed'})}\n\n"
                return
            if rt.state in {JobState.COMPLETED, JobState.PARTIAL, JobState.FAILED, JobState.CANCELLED}:
                yield f"data: {json.dumps({'type': 'done', 'status': rt.state.value})}\n\n"
                return
            sub_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
            rt.subscribers.append(sub_q)
            try:
                while True:
                    evt = await sub_q.get()
                    yield f"data: {json.dumps(evt)}\n\n"
                    if evt.get("type") == "done":
                        break
            finally:
                if sub_q in rt.subscribers:
                    rt.subscribers.remove(sub_q)

        return StreamingResponse(_stream(), media_type="text/event-stream")

    @app.get("/api/v1/jobs/{job_id}/export/{fmt}")
    async def api_export_job(job_id: str, fmt: str) -> Response:
        rep: Report | None = None
        rt = jobs.get(job_id)
        if rt and rt.report:
            rep = rt.report
        else:
            stored = cache.get_job(job_id)
            if stored and stored.get("report"):
                rep = Report.model_validate(stored["report"])
        if rep is None:
            raise HTTPException(status_code=404, detail="Report not ready or not found")

        fmt_l = fmt.lower()
        if fmt_l == "json":
            return PlainTextResponse(render_json(rep), media_type="application/json")
        if fmt_l == "html":
            return HTMLResponse(render_html(rep))
        if fmt_l in {"md", "markdown"}:
            return PlainTextResponse(render_markdown(rep), media_type="text/markdown")
        if fmt_l == "csv":
            return PlainTextResponse(render_csv(rep), media_type="text/csv")
        raise HTTPException(status_code=400, detail=f"Unsupported export format: {fmt}")

    @app.get("/api/v1/plugins")
    async def api_plugins() -> list[dict[str, Any]]:
        return registry.list_all()

    @app.get("/api/v1/config")
    async def api_config() -> dict[str, Any]:
        return cfg.safe_dump()

    # --- Web-UI Pages ---

    @app.get("/", response_class=HTMLResponse)
    async def page_index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "version": __version__,
                "stats": cache.stats(),
                "recent_jobs": cache.list_jobs(limit=15),
                "csrf_token": csrf_secret,
            },
        )

    @app.post("/jobs/launch")
    async def page_launch_job(
        csrf_token: str = Form(...),
        input_type: str = Form(...),
        value: str = Form(...),
        profile: str = Form("standard"),
        redact: str = Form(""),
    ) -> RedirectResponse:
        if not secrets.compare_digest(csrf_token, csrf_secret):
            raise HTTPException(status_code=403, detail="Invalid CSRF token")
        if profile not in DEFAULT_PROFILES:
            raise HTTPException(status_code=400, detail="Invalid profile")
        try:
            itype = InputType(input_type)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid input type") from exc
        redact_fields = [f.strip() for f in redact.split(",") if f.strip()]
        targets = [v.strip() for v in value.split(",") if v.strip()]
        if not targets:
            raise HTTPException(status_code=400, detail="At least one identifier is required")
        spec = JobSpec(
            queries=[QueryItem(type=itype, value=t) for t in targets],
            profile=profile,
            redact_fields=redact_fields,
        )
        _start_job(spec)
        return RedirectResponse(url=f"/jobs/{spec.job_id}", status_code=303)

    @app.get("/jobs/{job_id}", response_class=HTMLResponse)
    async def page_job_detail(request: Request, job_id: str) -> HTMLResponse:
        rt = jobs.get(job_id)
        report_data: dict[str, Any] | None = None
        status = "unknown"
        if rt is not None:
            status = rt.state.value
            if rt.report:
                report_data = rt.report.model_dump(mode="json")
        else:
            stored = cache.get_job(job_id)
            if stored is None:
                raise HTTPException(status_code=404, detail="Job not found")
            status = str(stored["status"])
            report_data = stored.get("report")
        return templates.TemplateResponse(
            request,
            "job.html",
            {"version": __version__, "job_id": job_id, "status": status, "report": report_data},
        )

    @app.get("/plugins", response_class=HTMLResponse)
    async def page_plugins(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "plugins.html",
            {"version": __version__, "plugins": registry.list_all()},
        )

    @app.get("/settings", response_class=HTMLResponse)
    async def page_settings(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "settings.html",
            {"version": __version__, "config": cfg.safe_dump()},
        )

    return app
