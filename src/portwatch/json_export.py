"""JSON Export.

Purpose
-------
Export the full AssessmentSession as a single structured JSON document, so
red-team/SOC tooling (SIEM ingestion, ELK, custom dashboards) can consume
PortWatch output without parsing HTML or stitching together multiple CSVs.

Output
------
One JSON file containing every data category already present in the
session (devices, findings, control_checks, events, detection_scenarios,
drift_items), using the same enum string values shown in the HTML report
and CSV exports for consistency across every output format.

Schema versioning
------------------
The output carries a top-level "schema_version" field (currently "1.1") so
downstream consumers (SIEM ingestion, custom tooling) can detect format
changes going forward. All pre-existing top-level keys from the original
format are unchanged -- "schema_version" and "app_version" are additive
fields only, so a consumer that already parses the session's existing keys
(devices, findings, control_checks, etc.) continues to work unmodified; it
only needs to start reading schema_version if it wants to react to future
format changes.

Error handling
--------------
Serialization never fabricates data; it is a direct dump of the session
dataclasses via dataclasses.asdict with Enum values converted to their
.value string.
"""
from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from enum import Enum
from pathlib import Path

from . import __version__ as app_version
from .logging_setup import get_logger
from .models import AssessmentSession

log = get_logger()

SCHEMA_VERSION = "1.1"


def _default(obj):
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj):
        return asdict(obj)
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def export_json(session: AssessmentSession, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = asdict(session, dict_factory=lambda items: {k: v for k, v in items})
    # Additive-only fields: existing consumers that read the session's
    # original keys (devices, findings, control_checks, ...) are unaffected.
    payload["schema_version"] = SCHEMA_VERSION
    payload["app_version"] = app_version
    # asdict() already recurses into nested dataclasses; Enum members inside
    # them are NOT converted by asdict, so re-serialize through json.dumps
    # with a default() handler as a second pass for safety.
    text = json.dumps(payload, indent=2, default=_default, ensure_ascii=False)
    output_path.write_text(text, encoding="utf-8")
    log.info("JSON export: session written to %s", output_path)
    return output_path
