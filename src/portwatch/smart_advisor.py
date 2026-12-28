"""Smart Incident Storyline, Containment Playbook & Zero-Touch Allowlist Advisor.

Turns raw USB/HID findings and inventory into:
  1. Blast-Radius Score (0-100) + readable Incident Storyline across attack vectors.
  2. Tailored, reversible Containment & Forensic Playbook (PowerShell commands
     scoped strictly to affected devices, plus rollback commands).
  3. Zero-Touch Allowlist Advisor that drafts an expiry-aware `rules.json`
     allowlist from verified low-risk peripherals while excluding risky hardware.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .exfiltration_analysis import COVERT_CHANNEL_SERVICES, STORAGE_SERVICES
from .fingerprint import AUTHORIZED_VENDORS
from .models import AssessmentSession, ControlStatus, Finding, RiskLevel, USBDevice

_RISK_WEIGHTS = {
    RiskLevel.CRITICAL: 35,
    RiskLevel.HIGH: 20,
    RiskLevel.MEDIUM: 10,
    RiskLevel.LOW: 3,
    RiskLevel.INFO: 0,
}

_SAFE_DRIVE_RE = re.compile(r"^([A-Za-z]:)")


def _sanitize_ps_single_quoted(value: str) -> str:
    """Escape single quotes for safe insertion into a PowerShell single-quoted literal."""
    return (value or "").replace("'", "''")


def build_incident_storyline_and_playbook(session: AssessmentSession) -> dict[str, Any]:
    """Synthesize findings, controls, and devices into a storyline, score, and playbook."""
    findings = session.findings
    controls = session.control_checks

    raw_score = sum(_RISK_WEIGHTS.get(f.risk_level, 0) for f in findings)
    failed_controls = [c for c in controls if c.status == ControlStatus.FAIL]
    raw_score += len(failed_controls) * 5
    blast_score = min(100, raw_score)

    if blast_score >= 70:
        posture = "CRITICAL"
    elif blast_score >= 40:
        posture = "ELEVATED"
    elif blast_score >= 15:
        posture = "GUARDED"
    else:
        posture = "LOW"

    vectors: dict[str, list[Finding]] = {
        "Data Exfiltration & Covert Channels": [],
        "HID / BadUSB & Hardware Spoofing": [],
        "Other Security Indicators": [],
    }
    for f in findings:
        if f.module == "exfiltration_analysis":
            vectors["Data Exfiltration & Covert Channels"].append(f)
        elif f.module == "hid_assessment":
            vectors["HID / BadUSB & Hardware Spoofing"].append(f)
        else:
            vectors["Other Security Indicators"].append(f)

    storyline: list[dict[str, Any]] = []
    for vector_name, items in vectors.items():
        if not items:
            continue
        highest = max(items, key=lambda x: _RISK_WEIGHTS.get(x.risk_level, 0))
        targets = sorted({f.affected_object for f in items if f.affected_object})
        storyline.append({
            "vector": vector_name,
            "count": len(items),
            "highest_risk": highest.risk_level.value,
            "summary": f"{len(items)} temuan terdeteksi; risiko tertinggi {highest.risk_level.value} pada {', '.join(targets[:3]) or 'host lokal'}.",
            "titles": [f.title for f in items[:5]],
        })

    # Build tailored, reversible PowerShell containment playbook
    isolate_cmds: list[str] = []
    rollback_cmds: list[str] = []
    forensic_cmds: list[str] = []
    hardening_cmds: list[str] = []
    seen_targets: set[str] = set()

    for f in findings:
        if f.risk_level not in (RiskLevel.CRITICAL, RiskLevel.HIGH):
            continue
        obj = (f.affected_object or "").strip()
        if not obj or obj in seen_targets:
            continue
        seen_targets.add(obj)

        drive_match = _SAFE_DRIVE_RE.match(obj)
        if drive_match:
            drv = drive_match.group(1)
            forensic_cmds.append(
                f"Get-ChildItem -Path '{drv}\\' -File -Recurse -ErrorAction SilentlyContinue | "
                "Get-FileHash -Algorithm SHA256 | Export-Csv -NoTypeInformation .\\usb_evidence_hashes.csv"
            )
        elif "\\" in obj:
            safe_id = _sanitize_ps_single_quoted(obj)
            isolate_cmds.append(f"Disable-PnpDevice -InstanceId '{safe_id}' -Confirm:$false")
            rollback_cmds.append(f"Enable-PnpDevice -InstanceId '{safe_id}' -Confirm:$false")

    for c in failed_controls:
        cname = (c.control_name or "").lower()
        if "removable storage" in cname or "write" in cname:
            hardening_cmds.append(
                "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}\" "
                "/v Deny_Write /t REG_DWORD /d 1 /f"
            )
        elif "autorun" in cname or "autoplay" in cname:
            hardening_cmds.append(
                "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\" "
                "/v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f"
            )

    return {
        "blast_radius_score": blast_score,
        "posture": posture,
        "total_findings": len(findings),
        "failed_controls_count": len(failed_controls),
        "storyline": storyline,
        "playbook": {
            "forensic_preservation": forensic_cmds,
            "device_isolation": isolate_cmds,
            "policy_hardening": list(dict.fromkeys(hardening_cmds)),
            "rollback_commands": rollback_cmds,
        },
    }


def suggest_safe_allowlist(
    devices: list[USBDevice],
    findings: list[Finding],
    *,
    expiry_days: int = 90,
) -> dict[str, Any]:
    """Draft an expiry-aware allowlist from verified low-risk devices, excluding risky hardware."""
    risky_objects = {(f.affected_object or "").strip().upper() for f in findings if f.affected_object}
    risky_vid_pids = {
        f"{d.vendor_id}:{d.product_id}".upper()
        for d in devices
        if d.vendor_id and d.product_id and d.device_id.upper() in risky_objects
    }

    expires_at = (datetime.now(timezone.utc) + timedelta(days=max(1, expiry_days))).strftime("%Y-%m-%dT23:59:59Z")
    draft_entries: list[dict[str, str]] = []
    excluded: list[dict[str, str]] = []
    seen_pairs: set[str] = set()

    for d in devices:
        if not d.vendor_id or not d.product_id:
            continue
        vid_pid = f"{d.vendor_id}:{d.product_id}".upper()
        if vid_pid in seen_pairs:
            continue

        svc = (d.driver_service or "").strip().lower()
        if svc in STORAGE_SERVICES or "usbstor" in d.device_id.upper():
            excluded.append({"vid_pid": vid_pid, "name": d.friendly_name, "reason": "Media penyimpanan eksternal (wajib approval manual)."})
            continue
        if svc in COVERT_CHANNEL_SERVICES:
            excluded.append({"vid_pid": vid_pid, "name": d.friendly_name, "reason": f"Kanal jaringan/serial ({d.driver_service})."})
            continue
        if d.device_id.upper() in risky_objects or vid_pid in risky_vid_pids:
            excluded.append({"vid_pid": vid_pid, "name": d.friendly_name, "reason": "Terkait dengan temuan risiko pada sesi ini."})
            continue

        is_known_oem = d.vendor_id.upper() in AUTHORIZED_VENDORS
        if not d.has_stable_serial and not is_known_oem:
            excluded.append({"vid_pid": vid_pid, "name": d.friendly_name, "reason": "Tidak memiliki serial hardware stabil dan bukan OEM dikenal."})
            continue

        seen_pairs.add(vid_pid)
        draft_entries.append({
            "match": vid_pid,
            "owner": "IT-Endpoint-Baseline",
            "reason": f"Perangkat terverifikasi: {d.friendly_name} ({d.manufacturer or 'OEM'})",
            "ticket_id": "DRAFT-REVIEW-90D",
            "expires_at": expires_at,
        })

    return {
        "expires_at": expires_at,
        "recommended_count": len(draft_entries),
        "excluded_count": len(excluded),
        "rules_snippet": {"usb_allowlist": draft_entries},
        "excluded_devices": excluded,
    }
