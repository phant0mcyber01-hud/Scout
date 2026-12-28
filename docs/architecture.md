# Архитектура Scout

```text
CLI (Typer + Rich) ──┐
Web-UI (FastAPI)   ──┼──► Orchestrator (Plan → Dispatch → Collect → Aggregate)
REST API (/api/v1) ──┘          │                         │
                                ▼                         ▼
                      Plugin Registry             Resource Layer
                   (entry_points + semver)   (httpx/HTTP2, CircuitBreaker,
                                │             RateLimiter, ProxyPool, UA)
                                ▼                         │
                         OSINT Modules                    ▼
                  username / email / phone         SQLite WAL Cache
                  domain / image / custom          Report Exporters
```

## Принципы

1. **Изоляция модулей:** ошибки отдельных модулей перехватываются через `asyncio.gather(..., return_exceptions=True)` и не прерывают общий запуск.
2. **Идемпотентный кэш:** SQLite в режиме `WAL` с атомарными транзакциями (`BEGIN IMMEDIATE`) и TTL.
3. **Защита по умолчанию:** SSRF-фильтр (запрет приватных IP, `localhost`, `file://`, `gopher://`), защита от path traversal, TLS-верификация по умолчанию, маскирование секретов и опциональное редактирование PII (`--redact`).
4. **Расширяемость:** ядро не импортирует сторонние плагины напрямую — обнаружение происходит через `importlib.metadata.entry_points(group="scout.plugins")`.
