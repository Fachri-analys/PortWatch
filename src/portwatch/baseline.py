"""Baseline Comparison / Drift Detection.

Purpose
-------
Persist a lightweight snapshot of a run's USB/HID devices and security
control results, then compare a later run against it to surface what
changed: new/removed devices, and controls that are CONFIRMED to have
flipped between Compliant and Non-compliant. This is the piece most useful
for repeat engagements / continuous assessment, where "what changed since
last time" matters more than a single point-in-time report.

Prerequisites
-------------
None beyond having run usb_recon and/or security_control_validation at
least once to produce a snapshot to save.

Input
-----
AssessmentSession (current run) + a snapshot file path to save to or
compare against.

Process
-------
Device identity: keyed by USBDevice.device_id -- the full Windows device
instance ID (e.g. "USB\\VID_046D&PID_C52B\\5&326c0ca&0&1"), which is unique
per physical device interface regardless of whether a hardware serial
number is present. Composing the key from (vendor_id, product_id,
serial_number) instead -- as an earlier version of this module did -- would
silently overwrite distinct devices in the snapshot dict whenever their
serial_number is None or shared, which is common for devices without a
real hardware serial. device_id does not have this collision risk.

Control identity: keyed by control_name, compared on the four-state
`status` (ControlStatus: PASS/FAIL/UNKNOWN/NOT_APPLICABLE) rather than the
legacy tri-state `compliant` alone, so UNKNOWN and NOT_APPLICABLE are never
conflated with each other or with a confirmed PASS/FAIL change:
  - PASS <-> FAIL on both sides        -> change_type="changed" (confirmed)
  - either side UNKNOWN or NOT_APPLICABLE and they differ -> "status_unknown"
    (never reported as a confirmed configuration change)
  - control present in one run only    -> "control_added" / "control_removed"
Snapshots written by versions before `status` existed are read with
`status` backfilled from `compliant` for compatibility.

Every DriftItem additionally records old_value/new_value (the before/after
observed_state for controls; left blank for device add/remove, where
presence itself is the signal), observed_at (when the comparison ran), and
data_source (which module produced the compared values).

Output
------
save_snapshot(): writes a JSON snapshot file.
compare_to_baseline(): list[DriftItem].

Error handling
--------------
Missing/corrupt baseline file raises FileNotFoundError / json.JSONDecodeError
to the caller -- a silently-empty baseline would make "no drift found"
indistinguishable from "baseline couldn't be read", which is unsafe for an
assessment tool.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .logging_setup import get_logger
from .models import AssessmentSession, DriftItem, RiskLevel

log = get_logger()

DEVICE_DATA_SOURCE = "usb_recon: registry Enum\\USB,HID + CM_Locate_DevNodeW live-status"
CONTROL_DATA_SOURCE = "security_control_validation: registry + PowerShell queries"


def _status_of(info: dict) -> str:
    """Backfills `status` for snapshots written before the field existed,
    deriving PASS/FAIL/UNKNOWN from the legacy `compliant` value (NOT_
    APPLICABLE cannot be recovered this way and will read as UNKNOWN for
    old snapshots -- a documented, unavoidable limitation of upgrading a
    snapshot format after the fact)."""
    if "status" in info:
        return info["status"]
    compliant = info.get("compliant")
    if compliant is True:
        return "PASS"
    if compliant is False:
        return "FAIL"
    return "UNKNOWN"


def build_snapshot(session: AssessmentSession) -> dict:
    return {
        "engagement_name": session.engagement_name,
        "captured_at": session.started_at,
        "devices": {
            d.device_id: {
                "friendly_name": d.friendly_name,
                "vendor_id": d.vendor_id,
                "product_id": d.product_id,
                "is_hid": d.is_hid,
                "status": d.status,
                "has_stable_serial": d.has_stable_serial,
            }
            for d in session.devices
        },
        "controls": {
            c.control_name: {
                "compliant": c.compliant,
                "status": c.status.value if c.status else None,
                "observed_state": c.observed_state,
            }
            for c in session.control_checks
        },
    }


def save_snapshot(session: AssessmentSession, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_snapshot(session), indent=2), encoding="utf-8")
    log.info("Baseline snapshot saved: %s", path)
    return path


def load_snapshot(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _compare_devices(current_devices: dict, baseline_devices: dict) -> list[DriftItem]:
    drift: list[DriftItem] = []
    now = datetime.now().isoformat(timespec="seconds")
    for key, info in current_devices.items():
        if key not in baseline_devices:
            drift.append(
                DriftItem(
                    category="device", change_type="added", identifier=key,
                    detail=f"New device since baseline: {info.get('friendly_name') or key}",
                    risk_level=RiskLevel.MEDIUM,
                    old_value="", new_value=info.get("status", ""),
                    observed_at=now, data_source=DEVICE_DATA_SOURCE,
                )
            )
    for key, info in baseline_devices.items():
        if key not in current_devices:
            drift.append(
                DriftItem(
                    category="device", change_type="removed", identifier=key,
                    detail=f"Device present in baseline no longer observed: {info.get('friendly_name') or key}",
                    risk_level=RiskLevel.LOW,
                    old_value=info.get("status", ""), new_value="",
                    observed_at=now, data_source=DEVICE_DATA_SOURCE,
                )
            )
    return drift


def _compare_controls(current_controls: dict, baseline_controls: dict) -> list[DriftItem]:
    drift: list[DriftItem] = []
    now = datetime.now().isoformat(timespec="seconds")

    for name, info in current_controls.items():
        if name not in baseline_controls:
            drift.append(
                DriftItem(
                    category="control", change_type="control_added", identifier=name,
                    detail=f"'{name}' was checked this run but is not present in the baseline "
                           f"(baseline may predate this check being added).",
                    risk_level=RiskLevel.INFO,
                    old_value="", new_value=info.get("observed_state", ""),
                    observed_at=now, data_source=CONTROL_DATA_SOURCE,
                )
            )
            continue

        base_info = baseline_controls[name]
        base_status = _status_of(base_info)
        cur_status = _status_of(info)
        base_observed = base_info.get("observed_state", "")
        cur_observed = info.get("observed_state", "")

        if base_status in ("UNKNOWN", "NOT_APPLICABLE") or cur_status in ("UNKNOWN", "NOT_APPLICABLE"):
            # At least one side could not be confidently resolved to a
            # PASS/FAIL verdict -- never report this as a confirmed
            # configuration change, only as an inability to compare, so a
            # transient query failure or an inapplicable precondition can't
            # be mistaken for drift.
            if base_status != cur_status:
                drift.append(
                    DriftItem(
                        category="control", change_type="status_unknown", identifier=name,
                        detail=f"'{name}' status changed from {base_status} to {cur_status} "
                               f"(baseline observed {base_observed!r}, current observed {cur_observed!r}). "
                               f"This is NOT a confirmed configuration change -- at least one side is "
                               f"Unknown or Not Applicable, not a confirmed PASS/FAIL.",
                        risk_level=RiskLevel.INFO,
                        old_value=base_observed, new_value=cur_observed,
                        observed_at=now, data_source=CONTROL_DATA_SOURCE,
                    )
                )
            continue

        if base_status != cur_status:
            direction = "became non-compliant (FAIL)" if cur_status == "FAIL" else "became compliant (PASS)"
            drift.append(
                DriftItem(
                    category="control", change_type="changed", identifier=name,
                    detail=f"'{name}' {direction} since baseline "
                           f"(was {base_observed!r}, now {cur_observed!r}).",
                    risk_level=RiskLevel.HIGH if cur_status == "FAIL" else RiskLevel.INFO,
                    old_value=base_observed, new_value=cur_observed,
                    observed_at=now, data_source=CONTROL_DATA_SOURCE,
                )
            )

    for name, info in baseline_controls.items():
        if name not in current_controls:
            drift.append(
                DriftItem(
                    category="control", change_type="control_removed", identifier=name,
                    detail=f"'{name}' was present in the baseline but was not checked this run.",
                    risk_level=RiskLevel.INFO,
                    old_value=info.get("observed_state", ""), new_value="",
                    observed_at=now, data_source=CONTROL_DATA_SOURCE,
                )
            )

    return drift


def compare_to_baseline(session: AssessmentSession, baseline: dict) -> list[DriftItem]:
    current = build_snapshot(session)
    drift = _compare_devices(current["devices"], baseline.get("devices", {}))
    drift += _compare_controls(current["controls"], baseline.get("controls", {}))
    log.info("Baseline comparison: %d drift item(s) found.", len(drift))
    return drift
