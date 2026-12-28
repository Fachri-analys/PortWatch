"""JSON serialization utilities for PortWatch Web API."""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime
from enum import Enum
from typing import Any


def serialize_data(obj: Any) -> Any:
    """Recursively convert Enums, Dataclasses, and Paths to JSON-friendly primitives."""
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: serialize_data(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple, set)):
        return [serialize_data(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): serialize_data(v) for k, v in obj.items()}
    if hasattr(obj, "__fspath__"):  # Path objects
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj
