# Конфигурация и секреты Scout

## Файл конфигурации (`config/config.yaml`)

Полный шаблон находится в [config/config.example.yaml](../config/config.example.yaml).
Профили запуска (`quick`, `standard`, `deep`, `stealth`) описаны в [config/profiles.yaml](../config/profiles.yaml).

## Переменные окружения и секреты

Секреты (API-ключи) никогда не хранятся в коде и не попадают в логи/отчёты.
Используйте `.env` (см. `.env.example`), переменные окружения или системный `keyring`:

| Сервис | Переменная | Обязателен |
|---|---|---|
| Have I Been Pwned | `HIBP_API_KEY` | Нет (пропускается с `missing_api_key`) |
| Shodan | `SHODAN_API_KEY` | Нет |
| VirusTotal | `VIRUSTOTAL_API_KEY` | Нет |
| URLScan | `URLSCAN_API_KEY` | Нет |
| Numverify | `NUMVERIFY_API_KEY` | Нет |
| Web-UI Auth | `SCOUT_AUTH_TOKEN` | Нет |

Проверить активную конфигурацию (с маскированием секретов):

```bash
scout config show
scout config validate
```
