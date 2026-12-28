"""Plugin registry and dynamic dispatcher for PortWatch."""
from __future__ import annotations

import importlib
import inspect
from pathlib import Path
from typing import Any, Optional, Type

from .base import BaseAssessmentPlugin
from ..logging_setup import get_logger
from ..models import AssessmentSession

log = get_logger()


class PluginRegistry:
    """Singleton registry managing registration and execution of assessment plugins."""

    _instance: Optional[PluginRegistry] = None

    def __new__(cls) -> PluginRegistry:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._plugins = {}
        return cls._instance

    def register(self, plugin_cls: Type[BaseAssessmentPlugin]) -> Type[BaseAssessmentPlugin]:
        """Register a plugin class instance."""
        plugin = plugin_cls()
        if plugin.name in self._plugins:
            log.warning("Overwriting existing plugin registration for '%s'", plugin.name)
        self._plugins[plugin.name] = plugin
        log.info("Registered plugin: %s v%s (%s)", plugin.name, plugin.version, plugin.category)
        return plugin_cls

    def get(self, name: str) -> Optional[BaseAssessmentPlugin]:
        """Retrieve a registered plugin by name."""
        return self._plugins.get(name)

    def list_plugins(self, category: Optional[str] = None) -> list[BaseAssessmentPlugin]:
        """List all registered plugins, optionally filtered by category."""
        plugins = list(self._plugins.values())
        if category:
            return [p for p in plugins if p.category == category]
        return plugins

    def execute_plugin(self, name: str, session: AssessmentSession, **kwargs: Any) -> Any:
        """Execute a single plugin with safety checks."""
        plugin = self.get(name)
        if not plugin:
            raise KeyError(f"Plugin '{name}' not found in registry.")

        if not plugin.is_applicable(session):
            log.info("Plugin '%s' is not applicable for current session. Skipping.", name)
            return None

        log.info("Executing plugin '%s'...", name)
        return plugin.execute(session, **kwargs)

    def execute_category(self, category: str, session: AssessmentSession, **kwargs: Any) -> dict[str, Any]:
        """Execute all plugins in a given category."""
        results = {}
        for plugin in self.list_plugins(category=category):
            if plugin.is_applicable(session):
                try:
                    res = plugin.execute(session, **kwargs)
                    results[plugin.name] = res
                except Exception as exc:
                    log.error("Error executing plugin '%s': %s", plugin.name, exc)
                    results[plugin.name] = {"error": str(exc)}
        return results


# Global singleton instance
registry = PluginRegistry()
