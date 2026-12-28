# Contributing to Scout

Спасибо за интерес к развитию **Scout**!

## Разработка и локальный запуск

```bash
git clone https://github.com/phant0mcyber01-hud/Scout.git
cd Scout
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

## Проверки перед Pull Request

```bash
ruff check src tests scripts
mypy
pytest -v
```

## Чек-лист

- Все новые модули реализуются как плагины на базе `scout.sdk.BaseModule` с манифестом `plugin.yaml`.
- Никаких секретов, токенов и `.env` в коммитах (используйте `pre-commit`).
- Все внешние входы валидируются и проходят SSRF-защиту (`scout.core.security`).
- Инструмент предназначен исключительно для легального сбора данных из публичных источников (см. [docs/ethics.md](docs/ethics.md)).
