# Scout

**Scout** — быстрая, стабильная, модульная OSINT-платформа с CLI (`scout`), локальным Web-UI (`scout serve`), REST API, SQLite-кэшем и плагинной системой (`scout.sdk`).

> **Дисклеймер:** Данные собираются исключительно из открытых публичных источников. Используйте инструмент ответственно и строго в рамках законодательства.

## Возможности

- **Ядро и оркестрация:** асинхронный оркестратор (`asyncio` + `httpx[http2]`), профили (`quick`, `standard`, `deep`, `stealth`), идемпотентный SQLite-кэш с TTL (WAL mode), circuit breaker, per-host rate limiting, SSRF-защита и graceful shutdown.
- **Плагинная система и SDK:** автообнаружение модулей через `entry_points` (`scout.plugins`), манифесты `plugin.yaml`, проверка совместимости по semver.
- **Модули:**
  - `username` — асинхронная проверка никнеймов по базе сайтов (`sites.yaml`), 3 стратегии детекции (`status_code`, `body_regex`, `redirect`), ротация UA, прокси-пул, пользовательские списки (`--sites-file`).
  - `email` — валидация RFC 5322, async DNS (`MX`/`SPF`/`DMARC`), HIBP API v3 (пропуск при отсутствии ключа), настраиваемые сервисы (`email_services.yaml`), опциональный локальный поиск по дампам.
  - `phone` — парсинг `phonenumbers` (E.164, страна, регион, оператор, тип линии), deep-link карта присутствия (WhatsApp/Telegram/Viber/Signal), опциональный Numverify API.
  - `domain` — RDAP + WHOIS, async DNS (`A`/`AAAA`/`MX`/`TXT`/`NS`/`CNAME`/`SOA`), CT-логи (`crt.sh`), SSL-сертификаты (`cryptography`), HTTP-редиректы, заголовки технологий, `robots.txt` / `sitemap.xml`.
  - `image` — определение типа по magic-bytes, EXIF (включая GPS), XMP/IPTC, хэши (`MD5`/`SHA1`/`SHA256`/`pHash`), санитизация метаданных (`--strip-metadata`).
- **Отчёты и экспорт:** единый сводный отчёт `scout report`, форматы JSON (schema v1.0 + SHA-256 подпись), HTML (Jinja2), Markdown, CSV, PDF (опционально через WeasyPrint), маскирование полей (`--redact email,phone`).
- **Web-UI:** FastAPI + Jinja2 + HTMX, SSE-прогресс, привязка к `127.0.0.1`, опциональный `--auth-token`, CSRF и CSP.

## Быстрый старт

Репозиторий: https://github.com/phant0mcyber01-hud/Scout

```bash
git clone https://github.com/phant0mcyber01-hud/Scout.git
cd Scout
```

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Примеры CLI

```bash
scout nick johndoe --profile standard --output html,json
scout email test@example.com --no-cache --output json
scout phone +14155552671
scout domain example.com --output md
scout image ./photo.jpg --strip-metadata
scout report --nick johndoe --email test@example.com --domain example.com --output html,json
scout serve --host 127.0.0.1 --port 8080
scout plugins list
scout cache stats
```

## Конфигурация и секреты

Скопируйте `.env.example` в `.env` и `config/config.example.yaml` в `config/config.yaml`.
Секреты (API-ключи) никогда не записываются в логи и отчёты; в YAML используются ссылки вида `${HIBP_API_KEY}`.

## Тестирование и качество

```bash
pytest
ruff check src tests
mypy
```
