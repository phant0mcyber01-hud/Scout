# Scout

[![CI](https://github.com/phant0mcyber01-hud/Scout/actions/workflows/ci.yml/badge.svg)](https://github.com/phant0mcyber01-hud/Scout/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Scout** — быстрая, кроссплатформенная (Windows / Linux / macOS) модульная OSINT-платформа с CLI (`scout`), локальным Web-UI (`scout serve`), REST API, SQLite-кэшем (WAL) и плагинной системой (`scout.sdk`).

> **Дисклеймер:** Данные собираются исключительно из открытых публичных источников. Используйте инструмент ответственно и строго в рамках законодательства.

## Модули

| Модуль | Версия | Назначение |
|---|---|---|
| `username` | `1.0.0` | Асинхронная проверка никнеймов по базе из 450 сайтов (`status_code`, `body_regex`, `redirect`, `header`), ротация 55 User-Agent, прокси-пул, `--sites-file` |
| `email` | `1.0.0` | Валидация RFC 5322, async DNS (`MX`/`SPF`/`DMARC`), HIBP API v3, публичные сервисы, локальные CSV/SQLite дампы |
| `phone` | `1.1.0` | Парсинг `phonenumbers` (E.164, страна, регион, оператор, тип линии), messenger deep-links, 15 PhoneInfoga-style Google/DuckDuckGo/Yandex dorks, опциональный Numverify API |
| `domain` | `1.1.0` | RDAP/WHOIS, async DNS (`A`/`AAAA`/`MX`/`TXT`/`NS`/`CNAME`/`SOA`), CT-логи (`crt.sh`), SSL-сертификаты (`certifi` + `cryptography`), редиректы, заголовки технологий, опциональные Shodan / VirusTotal / URLScan |
| `image` | `1.0.0` | MIME по magic-bytes, EXIF/GPS/XMP, хэши (`MD5`/`SHA1`/`SHA256`/`pHash`), санитизация метаданных (`--strip-metadata`) |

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

### Docker
```bash
docker compose up --build
# Web-UI будет доступен на http://127.0.0.1:8080
```

## Примеры CLI

```bash
# Проверка никнеймов, номеров, доменов (поддерживается несколько целей через запятую)
scout --profile standard nick "torvalds,octocat"
scout email test@example.com --no-cache --output json
scout phone "+14155552671,+442079460958"
scout domain example.com --output md
scout image ./photo.jpg --strip-metadata

# Единый сводный отчёт во все форматы + маскирование PII
scout --profile standard --output "console,html,json,md,csv" --redact "email,phone" report \
  --nick torvalds --email test@example.com --phone +14155552671 --domain example.com

# Локальный Web-UI и REST API
scout serve --host 127.0.0.1 --port 8080

# Управление плагинами, конфигом и кэшем
scout plugins list
scout plugins info domain
scout config get app.profile
scout config set net.timeout 10
scout cache stats
```

## Документация

- [docs/guide.md](docs/guide.md) — полная пошаговая инструкция пользователя
- [docs/architecture.md](docs/architecture.md) — архитектура и слои
- [docs/plugins.md](docs/plugins.md) — разработка плагинов через `scout.sdk` ([пример плагина](examples/scout-plugin-hello/))
- [docs/config.md](docs/config.md) — конфигурация и секреты (`.env` / `keyring`)
- [docs/ethics.md](docs/ethics.md) — этика и ограничения
- [SECURITY.md](SECURITY.md) — встроенные меры безопасности
- [CONTRIBUTING.md](CONTRIBUTING.md) — руководство для контрибьюторов
- [CHANGELOG.md](CHANGELOG.md) — история изменений

## Проверки и качество

```bash
ruff check src tests scripts
mypy
pytest -v
```
