# Полная инструкция по работе со Scout

## 1. Запуск из терминала (PowerShell)

```powershell
cd C:\Users\DilDa\.gemini\antigravity\scratch\scout
.\.venv\Scripts\Activate.ps1
```

---

## 2. Основные команды

### Проверка никнеймов (`nick`)
```powershell
# Один ник (профиль quick = 150 сайтов, standard = 400, deep = 450, stealth = медленно/тихо)
scout --profile standard nick "PeterGriffa"

# Несколько ников сразу через запятую
scout --profile quick nick "nick1,nick2,nick3"

# Со своим списком сайтов
scout nick "PeterGriffa" --sites-file .\my_sites.yaml
```

### Проверка email (`email`)
```powershell
scout email "user@example.com"
scout email "a@example.com,b@example.com"

# С локальным CSV/SQLite дампом (только легальные источники)
scout email "user@example.com" --dump .\local_breaches.csv
```

### Проверка телефона (`phone` + PhoneInfoga-style Google Dorks)
```powershell
scout phone "+14155552671"
scout phone "+14155552671,+442079460958"
```
Определяет формат `E.164`, страну, регион, оператора, тип линии, deep-links (WhatsApp, Telegram, Viber, Signal) и генерирует 15 целевых поисковых запросов (Google / DuckDuckGo / Yandex, соцсети, доски объявлений, справочники, документы, одноразовые SMS-номера).

### Проверка домена (`domain`)
```powershell
scout domain "example.com"
scout domain "example.com,iana.org"
```
Собирает RDAP/WHOIS, DNS (`A`/`AAAA`/`MX`/`TXT`/`NS`/`CNAME`/`SOA`), CT-логи (`crt.sh`), SSL-сертификат, цепочку редиректов, заголовки технологий, `robots.txt` и `sitemap.xml`.

### Анализ изображений (`image`)
```powershell
scout image ".\photo.jpg"

# Создать очищенную копию без EXIF/GPS/XMP метаданных
scout image ".\photo.jpg" --strip-metadata
```

### Единый сводный отчёт (`report`)
```powershell
scout --profile standard --output "console,html,json,md,csv" report `
  --nick "PeterGriffa" `
  --email "user@example.com" `
  --phone "+14155552671" `
  --domain "example.com"
```

---

## 3. Экспорт и кэш

> **Важно:** глобальные флаги (`--profile`, `--output`, `--out-dir`, `--redact`, `--no-cache`) всегда пишутся **перед** названием команды.

- **Мгновенный экспорт из кэша:** если ты только что прогнал поиск в консоль, повторная команда с `--output "html,json,md,csv"` возьмёт результат из SQLite за < 1 сек без повторных запросов в сеть:
  ```powershell
  scout --profile standard --output "html,json,md,csv" nick "PeterGriffa"
  ```
- **Выбор папки сохранения:** `--out-dir ".\reports\my_case"`
- **Открыть HTML-отчёт в браузере:** `start .\output\scout_<id>.html`
- **Скрыть PII перед отправкой отчёта:** `--redact "email,phone,nick"`
- **Игнорировать кэш (принудительный свежий скан):** `--no-cache`
- **Предпросмотр без выхода в сеть:** `--dry-run`

---

## 4. Web-UI (работа из браузера)

```powershell
scout serve --host 127.0.0.1 --port 8080
```
Открыть в браузере: `http://127.0.0.1:8080` (OpenAPI-документация: `http://127.0.0.1:8080/docs`).
Для защиты токеном: `scout serve --port 8080 --auth-token "my_secret"`.

---

## 5. Кэш, конфиг, плагины и API-ключи

```powershell
scout plugins list              # список модулей
scout config show               # текущий конфиг (ключи замаскированы)
scout cache stats               # статистика кэша
scout cache purge --yes         # очистить весь кэш
scout cache purge --older-than 7d --yes
scout cache export .\cache.json # выгрузить кэш в JSON
```

Для подключения API-ключей (HIBP, Shodan, VirusTotal, URLScan, Numverify) скопируй `.env.example` в `.env` и заполни нужные переменные.

---

## 6. Обновление базы сайтов и сборка `.exe`

```powershell
# Обновить базу сайтов до 450+
python scripts/update_sites.py --limit 450

# Собрать портативный scout.exe (требует pip install -e ".[build]")
python scripts/build_exe.py
```
