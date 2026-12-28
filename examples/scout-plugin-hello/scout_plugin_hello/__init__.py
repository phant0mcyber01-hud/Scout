"""Example third-party Scout plugin."""

from __future__ import annotations

from pathlib import Path

from scout.sdk import BaseModule, Context, ModuleResult, ModuleStatus


class HelloModule(BaseModule):
    name = "hello"
    version = "0.1.0"
    api_version = ">=1.0,<2.0"
    description = "Minimal example Scout plugin demonstrating BaseModule and entry_points"
    inputs = {"username"}
    priority = 200
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        ctx.report_progress(self.name, 1, 1, "done")
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=query,
            status=ModuleStatus.OK,
            findings=[{"type": "greeting", "message": f"Hello from plugin, {query}!"}],
            summary={"greeted": query},
        )
