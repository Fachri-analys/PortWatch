"""Abstract Base Class for PortWatch Assessment Plugins."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from ..models import AssessmentSession, Finding


class BaseAssessmentPlugin(ABC):
    """Lifecycle contract for all assessment, reconnaissance, and audit plugins."""

    name: str = "base_plugin"
    version: str = "1.0.0"
    category: str = "general"
    description: str = "Base plugin description"
    author: str = "PortWatch Core Team"

    def is_applicable(self, session: AssessmentSession) -> bool:
        """Evaluate preconditions before running (e.g. check platform, required data)."""
        return True

    @abstractmethod
    def execute(self, session: AssessmentSession, **kwargs: Any) -> Any:
        """Run the plugin assessment logic and return findings or updated artifacts."""
        pass

    def __repr__(self) -> str:
        return f"<Plugin name='{self.name}' version='{self.version}' category='{self.category}'>"
