# Разработка плагинов Scout (`scout.sdk`)

Каждый плагин Scout — отдельный Python-пакет с классом, наследующим `scout.sdk.BaseModule`, манифестом `plugin.yaml` и точкой входа `entry_points` в группе `scout.plugins`.

## Минимальный пример

```python
from scout.sdk import BaseModule, Context, ModuleResult, ModuleStatus

class HelloModule(BaseModule):
    name = "hello"
    version = "1.0.0"
    api_version = ">=1.0,<2.0"
    description = "Example custom plugin"
    inputs = {"username"}

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=query,
            status=ModuleStatus.OK,
            findings=[{"greeting": f"Hello, {query}!"}],
            summary={"ok": True},
        )
```

## Регистрация в `pyproject.toml`

```toml
[project.entry-points."scout.plugins"]
hello = "scout_plugin_hello:HelloModule"
```

После `pip install -e .` ядро Scout автоматически обнаружит плагин через `importlib.metadata.entry_points(group="scout.plugins")` и проверит совместимость `api_version` (semver).
