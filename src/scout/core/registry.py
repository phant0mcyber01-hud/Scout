"""Plugin registry with entry_points auto-discovery and semver API compatibility checks (FR-04..06)."""

from __future__ import annotations

from importlib import metadata

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version

from scout import __api_version__
from scout.core.errors import PluginError
from scout.core.logging import get_logger
from scout.sdk.base import BaseModule, PluginManifest

PLUGIN_GROUP = "scout.plugins"
logger = get_logger("registry")


class PluginRegistry:
    """Discovers, validates, and serves Scout OSINT plugin modules."""

    def __init__(self, core_api_version: str = __api_version__) -> None:
        self.core_api_version = Version(core_api_version)
        self._modules: dict[str, BaseModule] = {}
        self._disabled: set[str] = set()

    def register(self, module: BaseModule, check_compat: bool = True) -> None:
        """Register a module instance after checking its API version compatibility."""
        manifest = module.manifest()
        if check_compat:
            self._check_api_compatibility(manifest)
        self._modules[manifest.name] = module

    def _check_api_compatibility(self, manifest: PluginManifest) -> None:
        try:
            spec = SpecifierSet(manifest.api_version)
        except InvalidSpecifier as exc:
            raise PluginError(
                f"Plugin '{manifest.name}' has invalid api_version '{manifest.api_version}'."
            ) from exc
        if self.core_api_version not in spec:
            raise PluginError(
                f"Plugin '{manifest.name}' requires Scout API {manifest.api_version}, "
                f"but core API is {self.core_api_version}."
            )

    def discover(self, disabled: list[str] | None = None) -> int:
        """Discover plugins via importlib.metadata entry_points (group='scout.plugins')."""
        self._disabled = set(disabled or [])
        loaded = 0
        eps = metadata.entry_points(group=PLUGIN_GROUP)
        for ep in eps:
            try:
                cls = ep.load()
                if not isinstance(cls, type) or not issubclass(cls, BaseModule):
                    logger.warning("Skipping entry point '%s': not a BaseModule subclass.", ep.name)
                    continue
                instance = cls()
                self.register(instance)
                loaded += 1
            except Exception as exc:
                logger.warning("Failed to load plugin '%s': %s", ep.name, exc)

        # Fallback: if package wasn't installed with entry_points metadata yet, load built-ins
        if loaded == 0:
            loaded = self._load_builtin_fallback()
        return loaded

    def _load_builtin_fallback(self) -> int:
        from scout.modules.domain import DomainModule
        from scout.modules.email import EmailModule
        from scout.modules.image import ImageModule
        from scout.modules.phone import PhoneModule
        from scout.modules.username import UsernameModule

        count = 0
        for cls in (UsernameModule, EmailModule, PhoneModule, DomainModule, ImageModule):
            instance = cls()
            if instance.name not in self._modules:
                self.register(instance)
                count += 1
        return count

    def disable(self, name: str) -> None:
        self._disabled.add(name)

    def enable(self, name: str) -> None:
        self._disabled.discard(name)

    def is_enabled(self, name: str) -> bool:
        return name in self._modules and name not in self._disabled

    def get(self, name: str) -> BaseModule | None:
        return self._modules.get(name)

    def list_all(self) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for name in sorted(self._modules):
            mod = self._modules[name]
            manifest = mod.manifest()
            items.append(
                {
                    "name": manifest.name,
                    "version": manifest.version,
                    "api_version": manifest.api_version,
                    "description": manifest.description,
                    "inputs": manifest.inputs,
                    "requires_keys": manifest.requires_keys,
                    "enabled": name not in self._disabled,
                    "priority": mod.priority,
                }
            )
        return items

    def resolve_for_input(
        self,
        input_type: str,
        requested_modules: list[str] | None = None,
    ) -> list[BaseModule]:
        """Return enabled modules that accept `input_type`, ordered by priority."""
        matched: list[BaseModule] = []
        for name, mod in self._modules.items():
            if name in self._disabled:
                continue
            if requested_modules is not None and name not in requested_modules:
                continue
            if input_type in mod.inputs:
                matched.append(mod)
        matched.sort(key=lambda m: (m.priority, m.name))
        return matched
