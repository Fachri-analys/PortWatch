"""External Rules Management.

Purpose
-------
PortWatch already supported per-engagement overrides in two separate
places: hid_assessment.load_custom_programmable_hardware_list() (a JSON
file of VID:PID -> board name) and security_control_validation.run_all_
checks(baseline={...}) (a dict of expected values). This module adds a
SINGLE external JSON file that consolidates both, plus a USB allowlist,
so an operator/organization can maintain one rules file per environment
instead of juggling several inputs -- without changing either existing
function's own API (both still accept their original argument types
directly; this module is a convenience loader that feeds them).

Input
-----
A JSON file shaped like:
    {
      "security_baseline": {"autorun_nodrivetype": 255, ...},
      "hid_known_programmable_hardware": {"DEAD:BEEF": "Internal Board"},
      "usb_allowlist": ["046D:C52B", "USB\\VID_...\\..."]
    }
Any key may be omitted; omitted keys fall back to each module's own
built-in defaults (DEFAULT_BASELINE, KNOWN_PROGRAMMABLE_HID_VID_PID, no
allowlist) exactly as if load_rules() had not been used at all.

Output
------
RuleSet, ready to pass into the three existing functions:
    usb_recon.enumerate_usb_devices(allowlist=ruleset.usb_allowlist)
    hid_assessment.assess_hid_devices(custom_programmable_hardware=ruleset.hid_known_programmable_hardware)
    security_control_validation.run_all_checks(baseline=ruleset.security_baseline)

Error handling
--------------
A missing or malformed rules file logs a warning and returns an EMPTY
RuleSet (every field falls back to each module's own defaults) -- it
never raises and never silently applies a partial/corrupt ruleset as if
it were the operator's real intent.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .logging_setup import get_logger
from .sigma_engine import SigmaEvaluator, SigmaParser, SigmaRule
from .yara_engine import YaraEngine, YaraMatchResult

log = get_logger()


@dataclass
class AllowlistEntry:
    """Structured USB allowlist entry with audit metadata and optional expiry."""

    match: str
    owner: str = ""
    reason: str = ""
    ticket_id: str = ""
    expires_at: Optional[str] = None

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        if not self.expires_at:
            return False
        text = self.expires_at.strip()
        if not text:
            return False
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            exp = datetime.fromisoformat(text)
            ref = now or datetime.now(timezone.utc)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if ref.tzinfo is None:
                ref = ref.replace(tzinfo=timezone.utc)
            return ref > exp
        except ValueError:
            return False


@dataclass
class RuleSet:
    security_baseline: dict[str, object] = field(default_factory=dict)
    hid_known_programmable_hardware: dict[tuple[str, str], str] = field(default_factory=dict)
    usb_allowlist: list[str] = field(default_factory=list)
    allowlist_entries: list[AllowlistEntry] = field(default_factory=list)
    sigma_rules: list[SigmaRule] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (
            self.security_baseline
            or self.hid_known_programmable_hardware
            or self.usb_allowlist
            or self.sigma_rules
        )


def load_rules(path: Path) -> RuleSet:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("Could not load rules file %s: %s. Falling back to built-in defaults.", path, exc)
        return RuleSet()

    if not isinstance(raw, dict):
        log.warning("Rules file %s does not contain a JSON object at the top level; ignoring.", path)
        return RuleSet()

    security_baseline = raw.get("security_baseline", {})
    if not isinstance(security_baseline, dict):
        log.warning("Rules file %s: 'security_baseline' is not an object; ignoring that key.", path)
        security_baseline = {}

    hid_raw = raw.get("hid_known_programmable_hardware", {})
    hid_parsed: dict[tuple[str, str], str] = {}
    if isinstance(hid_raw, dict):
        for key, name in hid_raw.items():
            try:
                vid, pid = key.split(":")
                hid_parsed[(vid.strip().upper(), pid.strip().upper())] = name
            except ValueError:
                log.warning("Rules file %s: skipping malformed VID:PID key %r in hid_known_programmable_hardware.", path, key)
    elif hid_raw:
        log.warning("Rules file %s: 'hid_known_programmable_hardware' is not an object; ignoring that key.", path)

    raw_allowlist = raw.get("usb_allowlist", [])
    active_allowlist: list[str] = []
    structured_entries: list[AllowlistEntry] = []
    if not isinstance(raw_allowlist, list):
        log.warning("Rules file %s: 'usb_allowlist' is not a list; ignoring that key.", path)
    else:
        for item in raw_allowlist:
            if isinstance(item, str) and item.strip():
                entry = AllowlistEntry(match=item.strip())
                structured_entries.append(entry)
                active_allowlist.append(entry.match)
            elif isinstance(item, dict) and isinstance(item.get("match"), str) and item["match"].strip():
                entry = AllowlistEntry(
                    match=item["match"].strip(),
                    owner=str(item.get("owner") or ""),
                    reason=str(item.get("reason") or ""),
                    ticket_id=str(item.get("ticket_id") or ""),
                    expires_at=str(item["expires_at"]) if item.get("expires_at") else None,
                )
                structured_entries.append(entry)
                if entry.is_expired():
                    log.warning(
                        "Rules file %s: allowlist entry '%s' (owner=%s, ticket=%s) expired at %s; ignoring.",
                        path, entry.match, entry.owner or "-", entry.ticket_id or "-", entry.expires_at,
                    )
                else:
                    active_allowlist.append(entry.match)
            else:
                log.warning("Rules file %s: skipping invalid usb_allowlist item %r.", path, item)

    ruleset = RuleSet(
        security_baseline=security_baseline,
        hid_known_programmable_hardware=hid_parsed,
        usb_allowlist=active_allowlist,
        allowlist_entries=structured_entries,
    )
    log.info(
        "Rules loaded from %s: %d baseline override(s), %d HID reference entr(y/ies), %d allowlist entr(y/ies).",
        path, len(ruleset.security_baseline), len(ruleset.hid_known_programmable_hardware), len(ruleset.usb_allowlist),
    )
    return ruleset


def write_example_rules(path: Path) -> Path:
    """Writes a commented example rules file an operator can copy and
    edit. Not loaded automatically by anything -- purely a convenience for
    getting started."""
    example = {
        "_comment": "PortWatch external rules file. Any key may be omitted.",
        "security_baseline": {
            "autorun_nodrivetype": 255,
            "require_removable_storage_write_block": False,
            "windows_update_max_days_stale": 35,
        },
        "hid_known_programmable_hardware": {
            "DEAD:BEEF": "Example Internal Red Team Board"
        },
        "usb_allowlist": [
            "046D:C52B",
            "USB\\VID_046D&PID_C52B\\5&326c0ca&0&1",
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(example, indent=2), encoding="utf-8")
    return path
