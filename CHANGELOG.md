# Changelog

All notable changes to **Scout** will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-28

### Added
- Core async orchestrator with profiles (`quick`, `standard`, `deep`, `stealth`), TTL SQLite cache (WAL), circuit breaker, per-host rate limiting, UA rotation, proxy pool, and SSRF/path-traversal protection.
- Plugin SDK (`scout.sdk`) with `entry_points` auto-discovery, `plugin.yaml` manifests, and semver API compatibility checks.
- Built-in OSINT modules: `username`, `email`, `phone`, `domain`, `image`.
- Report builder with JSON (schema v1.0 + SHA-256), responsive HTML, Markdown, CSV, optional PDF export, and `--redact` PII masking.
- Typer + Rich CLI (`scout`) with RU/EN localization and `--dry-run` support.
- Local FastAPI + Jinja2 + HTMX Web-UI (`scout serve`) with SSE progress, REST API `/api/v1/*`, CSRF, and CSP headers.
