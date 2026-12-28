"""Sigma rule parsing and evaluation engine for PortWatch.

Parses Sigma detection rules (YAML format) and evaluates them against
EventRecord lists collected during a PortWatch session.  Focuses on
Windows Event Log detection rules relevant to USB/HID security.

Reference: https://sigmahq.io/docs/specification.html

This module ships three built-in Sigma rules covering common USB/HID
attack-surface events so that PortWatch can surface matches even when
no external rule repository is configured.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .logging_setup import get_logger
from .models import EventRecord

# ---------------------------------------------------------------------------
# YAML import -- graceful degradation if PyYAML is missing
# ---------------------------------------------------------------------------
try:
    import yaml

    _HAS_YAML = True
except ImportError:  # pragma: no cover
    _HAS_YAML = False

logger = get_logger()


# ============================================================================
# Data classes
# ============================================================================


@dataclass
class SigmaRule:
    """In-memory representation of a single Sigma rule."""

    id: str
    title: str
    status: str
    level: str
    description: str
    logsource: dict[str, str]  # product, category, service
    detection: dict[str, Any]
    fields: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class SigmaMatchResult:
    """Result of evaluating one Sigma rule against a set of events."""

    rule_id: str
    rule_title: str
    matched_events: list[int] = field(default_factory=list)  # event_ids
    match_count: int = 0


# ============================================================================
# Built-in USB/HID Sigma rules (YAML text)
# ============================================================================

_BUILTIN_RULE_USB_PNP_CONNECTION = """\
title: USB Device Connection via UserPnp
id: pw-sigma-usb-pnp-001
status: stable
level: informational
description: >
    Detects a USB device being installed or connected, logged by the
    Microsoft-Windows-UserPnp provider (Event ID 20001 in the
    Microsoft-Windows-UserPnp/Operational log).
logsource:
    product: windows
    service: Microsoft-Windows-UserPnp/Operational
detection:
    selection:
        EventID: 20001
    condition: selection
fields:
    - source
    - message
tags:
    - attack.initial_access
    - attack.t1200
"""

_BUILTIN_RULE_USB_MASS_STORAGE = """\
title: New USB Mass Storage Device
id: pw-sigma-usb-storage-002
status: stable
level: medium
description: >
    Detects Event IDs 400 and 410 typically logged when a new USB mass
    storage device is mounted.  These may appear in the
    Microsoft-Windows-Kernel-PnP/Device Configuration log or the
    System log depending on the Windows version.
logsource:
    product: windows
    service: System
detection:
    selection_400:
        EventID: 400
    selection_410:
        EventID: 410
    keywords:
        - USBSTOR
        - USB\\\\VID_
    condition: (selection_400 or selection_410) and keywords
fields:
    - source
    - message
tags:
    - attack.initial_access
    - attack.t1091
"""

_BUILTIN_RULE_HID_KEYBOARD = """\
title: Suspicious HID Keyboard Addition
id: pw-sigma-hid-keyboard-003
status: experimental
level: high
description: >
    Detects events that indicate a new HID keyboard device was plugged in.
    Attackers commonly use BadUSB / Rubber Ducky devices that register
    as standard keyboards (Usage Page 0x01, Usage 0x06).
logsource:
    product: windows
    service: Microsoft-Windows-UserPnp/Operational
detection:
    selection:
        EventID: 20001
    keywords:
        - HID\\\\VID_
        - HID_DEVICE_UP:0001_U:0006
        - keyboard
        - Keyboard
    condition: selection and keywords
fields:
    - source
    - message
tags:
    - attack.execution
    - attack.t1059
    - attack.t1200
"""

BUILTIN_SIGMA_RULES_YAML: list[str] = [
    _BUILTIN_RULE_USB_PNP_CONNECTION,
    _BUILTIN_RULE_USB_MASS_STORAGE,
    _BUILTIN_RULE_HID_KEYBOARD,
]


# ============================================================================
# Parser
# ============================================================================


class SigmaParser:
    """Parse Sigma rules from YAML text, files, or directories."""

    # -- public API ----------------------------------------------------------

    def parse_rule(self, yaml_text: str) -> SigmaRule:
        """Parse a single Sigma rule from *yaml_text*.

        Raises ``RuntimeError`` if PyYAML is not installed, or
        ``ValueError`` if required fields are missing.
        """
        if not _HAS_YAML:
            raise RuntimeError(
                "PyYAML is required for Sigma rule parsing.  "
                "Install it with:  pip install pyyaml"
            )
        data = yaml.safe_load(yaml_text)
        if not isinstance(data, dict):
            raise ValueError("Sigma rule YAML must be a mapping at top level")
        return self._dict_to_rule(data)

    def parse_file(self, path: Path) -> SigmaRule:
        """Load and parse a Sigma rule from a YAML file."""
        text = Path(path).read_text(encoding="utf-8")
        return self.parse_rule(text)

    def parse_directory(self, dir_path: Path) -> list[SigmaRule]:
        """Load all ``.yml`` / ``.yaml`` Sigma rules under *dir_path*."""
        rules: list[SigmaRule] = []
        dp = Path(dir_path)
        if not dp.is_dir():
            logger.warning("Sigma rule directory does not exist: %s", dp)
            return rules
        for yml_file in sorted(dp.glob("**/*.yml")) + sorted(dp.glob("**/*.yaml")):
            try:
                rules.append(self.parse_file(yml_file))
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping invalid Sigma rule %s: %s", yml_file.name, exc)
        return rules

    def load_builtins(self) -> list[SigmaRule]:
        """Parse and return all built-in PortWatch Sigma rules."""
        return [self.parse_rule(y) for y in BUILTIN_SIGMA_RULES_YAML]

    # -- internals -----------------------------------------------------------

    @staticmethod
    def _dict_to_rule(data: dict[str, Any]) -> SigmaRule:
        """Validate and convert a parsed YAML dict to a ``SigmaRule``."""
        required = ("title", "detection")
        for key in required:
            if key not in data:
                raise ValueError(f"Sigma rule is missing required key: '{key}'")

        logsource = data.get("logsource", {})
        if not isinstance(logsource, dict):
            logsource = {}

        detection = data.get("detection", {})
        if not isinstance(detection, dict):
            raise ValueError("Sigma 'detection' must be a mapping")

        return SigmaRule(
            id=str(data.get("id", "")),
            title=str(data["title"]),
            status=str(data.get("status", "experimental")),
            level=str(data.get("level", "informational")),
            description=str(data.get("description", "")),
            logsource=logsource,
            detection=detection,
            fields=[str(f) for f in data.get("fields", [])],
            tags=[str(t) for t in data.get("tags", [])],
        )


# ============================================================================
# Evaluator
# ============================================================================


class SigmaEvaluator:
    """Evaluate Sigma rules against a list of ``EventRecord`` objects.

    Supports the core Sigma condition grammar used by the built-in rules:

    * **Named selections** – field-level equality / list matching
      (e.g. ``EventID: 20001`` or ``EventID: [400, 410]``).
    * **Keywords** – substring matching against the event ``message``.
    * **Conditions** – ``and`` / ``or`` combinators of named selections
      and the special ``keywords`` identifier.
    """

    # -- public API ----------------------------------------------------------

    def evaluate(
        self,
        rule: SigmaRule,
        events: list[EventRecord],
    ) -> SigmaMatchResult:
        """Evaluate *rule* against *events* and return a match result."""
        matched_ids: list[int] = []
        for ev in events:
            if self._event_matches_rule(rule, ev):
                matched_ids.append(ev.event_id)
        return SigmaMatchResult(
            rule_id=rule.id,
            rule_title=rule.title,
            matched_events=matched_ids,
            match_count=len(matched_ids),
        )

    def evaluate_all(
        self,
        rules: list[SigmaRule],
        events: list[EventRecord],
    ) -> list[SigmaMatchResult]:
        """Evaluate every rule, returning only those with ≥ 1 match."""
        results: list[SigmaMatchResult] = []
        for rule in rules:
            result = self.evaluate(rule, events)
            if result.match_count > 0:
                results.append(result)
        return results

    # -- internals -----------------------------------------------------------

    def _event_matches_rule(self, rule: SigmaRule, event: EventRecord) -> bool:
        """Return True if *event* satisfies the rule's detection/condition."""
        detection = rule.detection
        condition = detection.get("condition", "")
        if not condition:
            return False

        # Pre-evaluate every named section (selection_* and keywords).
        section_results: dict[str, bool] = {}
        for key, value in detection.items():
            if key == "condition":
                continue
            if key == "keywords":
                section_results["keywords"] = self._match_keywords(value, event)
            else:
                section_results[key] = self._match_selection(value, event)

        return self._eval_condition(condition, section_results)

    # -- condition evaluator -------------------------------------------------

    @staticmethod
    def _eval_condition(condition: str, results: dict[str, bool]) -> bool:
        """Evaluate a simplified Sigma condition expression.

        Handles token sequences such as::

            selection
            selection and keywords
            (selection_400 or selection_410) and keywords
            1 of selection_*
        """
        # Handle "1 of selection_*" / "all of selection_*"
        of_match = re.match(r"(1|all)\s+of\s+(\S+)", condition)
        if of_match:
            quantifier, pattern = of_match.groups()
            pattern_re = re.compile("^" + pattern.replace("*", ".*") + "$")
            matches = [v for k, v in results.items() if pattern_re.match(k)]
            if quantifier == "1":
                return any(matches)
            return all(matches) if matches else False

        # Tokenise, then evaluate with basic precedence (parentheses first,
        # then AND, then OR).
        expr = condition
        # Replace section names with True/False strings
        for name in sorted(results, key=len, reverse=True):
            expr = expr.replace(name, str(results.get(name, False)))

        # Evaluate parenthesised sub-expressions iteratively
        while "(" in expr:
            expr = re.sub(
                r"\(([^()]+)\)",
                lambda m: str(_eval_simple(m.group(1))),
                expr,
            )
        return _eval_simple(expr)

    # -- selection / keyword matching ----------------------------------------

    @staticmethod
    def _match_selection(selection: Any, event: EventRecord) -> bool:
        """Match a named Sigma selection (field-value map) against *event*.

        A selection is typically a dict like ``{EventID: 20001}`` or a
        list of dicts (implicit OR).
        """
        if isinstance(selection, dict):
            return _fields_match(selection, event)
        if isinstance(selection, list):
            # List of dicts → any match wins (OR).
            if all(isinstance(s, dict) for s in selection):
                return any(_fields_match(s, event) for s in selection)
            # Flat list of scalars → treat as keywords (substring in message)
            return any(str(kw) in (event.message or "") for kw in selection)
        return False

    @staticmethod
    def _match_keywords(keywords: Any, event: EventRecord) -> bool:
        """Match the ``keywords`` section (list of substrings in message)."""
        msg = (event.message or "") + " " + (event.source or "")
        if isinstance(keywords, list):
            return any(str(kw) in msg for kw in keywords)
        if isinstance(keywords, str):
            return keywords in msg
        return False


# ============================================================================
# Helper utilities (module-private)
# ============================================================================


def _fields_match(field_map: dict[str, Any], event: EventRecord) -> bool:
    """Return True if all field constraints in *field_map* match *event*."""
    for field_name, expected in field_map.items():
        actual = _get_event_field(event, field_name)
        if actual is None:
            return False
        if isinstance(expected, list):
            # Any listed value matches → True
            if not any(_value_eq(actual, v) for v in expected):
                return False
        else:
            if not _value_eq(actual, expected):
                return False
    return True


def _get_event_field(event: EventRecord, name: str) -> Any:
    """Resolve a Sigma field name to an ``EventRecord`` attribute value."""
    canonical = name.lower().replace(" ", "_")
    alias_map: dict[str, str] = {
        "eventid": "event_id",
        "event_id": "event_id",
        "logname": "log_name",
        "log_name": "log_name",
        "source": "source",
        "provider_name": "source",
        "level": "level",
        "message": "message",
        "computer": "computer",
        "user": "user",
        "timecreated": "time_created",
        "time_created": "time_created",
    }
    attr = alias_map.get(canonical)
    if attr:
        return getattr(event, attr, None)
    return None


def _value_eq(actual: Any, expected: Any) -> bool:
    """Flexible equality: numeric coercion and case-insensitive strings."""
    if isinstance(expected, int):
        try:
            return int(actual) == expected
        except (ValueError, TypeError):
            return False
    return str(actual).lower() == str(expected).lower()


def _eval_simple(expr: str) -> bool:
    """Evaluate a flat boolean expression with ``and`` / ``or`` tokens."""
    tokens = expr.strip().split()
    if not tokens:
        return False

    # Resolve OR first (lower precedence)
    if "or" in tokens:
        parts: list[list[str]] = []
        current: list[str] = []
        for t in tokens:
            if t == "or":
                parts.append(current)
                current = []
            else:
                current.append(t)
        parts.append(current)
        return any(_eval_and_group(p) for p in parts)

    return _eval_and_group(tokens)


def _eval_and_group(tokens: list[str]) -> bool:
    """Evaluate tokens joined by ``and``."""
    values: list[bool] = []
    for t in tokens:
        if t == "and":
            continue
        values.append(t == "True")
    return all(values) if values else False
