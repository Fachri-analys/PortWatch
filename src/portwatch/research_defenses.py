"""Research-Backed USB/HID Defenses.

Implements three peer-reviewed detection & mediation techniques:
  1. GoodUSB Expectation Mediation (Tian et al., ACSAC 2015, DOI: 10.1145/2818000.2818040):
     Flags devices whose active driver/capability (e.g. HID keyboard or RNDIS)
     violates their declared/expected functional role (e.g. storage/audio/printer/charger).
  2. Free-Text Keystroke Dynamics CV/Jitter Analysis (SPIN 2021, DOI: 10.1109/SPIN52536.2021.9566083):
     Detects *paced/throttled* keystroke injections that evade raw WPM/KPM thresholds
     by measuring Inter-Keystroke Latency (IKL) Coefficient of Variation (CV).
  3. HID-to-Shell Temporal Correlation (arXiv 2023, DOI: 10.48550/arXiv.2302.04541):
     Correlates recent HID device arrivals with shell/script process execution
     (powershell.exe, cmd.exe, mshta.exe, wscript.exe) within a short window.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Optional

from .models import ConfidenceLevel, Finding, FindingType, RiskLevel, USBDevice, merge_findings

_EXPECTED_ROLE_RULES: dict[str, dict[str, Any]] = {
    "storage": {
        "name_tokens": ("flash", "thumb", "sandisk", "kingston", "seagate", "wd ", "elements", "mass storage", "usbstor"),
        "forbidden_services": {"hidusb", "kbdhid", "mouhid", "rndismp", "usb8023"},
        "reason": "Media penyimpanan seharusnya tidak mengekspos antarmuka HID keyboard/mouse atau RNDIS.",
    },
    "audio_video": {
        "name_tokens": ("headset", "speaker", "microphone", "audio", "webcam", "camera"),
        "forbidden_services": {"usbstor", "disk", "rndismp", "usb8023"},
        "reason": "Perangkat audio/video seharusnya tidak mengekspos antarmuka penyimpanan massal atau jaringan RNDIS.",
    },
    "printer": {
        "name_tokens": ("printer", "laserjet", "deskjet", "epson", "canon"),
        "forbidden_services": {"hidusb", "kbdhid", "usbstor", "rndismp"},
        "reason": "Printer seharusnya tidak mengekspos driver keyboard HID atau RNDIS.",
    },
}

_SHELL_PROCS = ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe")


def evaluate_goodusb_expectation(
    devices: list[USBDevice],
    explicit_roles: Optional[dict[str, str]] = None,
) -> list[Finding]:
    """GoodUSB-inspired capability mediation: compare expected role vs actual driver/HID state."""
    raw_findings: list[Finding] = []
    roles_map = {k.upper(): v.lower() for k, v in (explicit_roles or {}).items()}

    for d in devices:
        if d.allowlist_match is True:
            continue
        if (d.status or "").strip().upper() != "OK":
            continue

        svc = (d.driver_service or "").strip().lower()
        name_low = (d.friendly_name or "").lower()
        vid_pid = f"{d.vendor_id}:{d.product_id}".upper() if d.vendor_id and d.product_id else ""

        matched_role = roles_map.get(d.device_id.upper()) or (roles_map.get(vid_pid) if vid_pid else None)
        if not matched_role:
            for role_key, spec in _EXPECTED_ROLE_RULES.items():
                if any(tok in name_low for tok in spec["name_tokens"]):
                    matched_role = role_key
                    break

        if not matched_role or matched_role not in _EXPECTED_ROLE_RULES:
            continue

        spec = _EXPECTED_ROLE_RULES[matched_role]
        violates_service = svc in spec["forbidden_services"]
        violates_hid = d.is_hid and matched_role in ("storage", "printer")
        if not (violates_service or violates_hid):
            continue

        raw_findings.append(
            Finding(
                module="research_defenses",
                title=f"Pelanggaran Ekspektasi Kapabilitas GoodUSB ({d.friendly_name})",
                description=(
                    f"Perangkat '{d.friendly_name}' (peran diharapkan: {matched_role}) mengekspos kapabilitas "
                    f"yang tidak sesuai (is_hid={d.is_hid}, service='{d.driver_service or 'unknown'}'). {spec['reason']}"
                ),
                risk_level=RiskLevel.HIGH,
                confidence=ConfidenceLevel.LIKELY,
                affected_object=d.device_id,
                finding_type=FindingType.INDICATOR,
                assessment_criteria="GoodUSB capability mediation (DOI: 10.1145/2818000.2818040).",
                data_source="PortWatch GoodUSB Mediation Engine",
                evidence=[
                    f"Expected role: {matched_role}",
                    f"Observed is_hid={d.is_hid}, driver_service={d.driver_service}",
                    "Reference DOI: 10.1145/2818000.2818040",
                ],
                mitre_techniques=["T1200 (Hardware Additions)", "T1036 (Masquerading)"],
                potential_impact="Perangkat BadUSB sering menyamar sebagai periferal biasa sambil mendaftarkan antarmuka HID atau RNDIS.",
                recommendation="Cabut perangkat dan verifikasi deskriptor USB; blokir interface yang tidak sesuai ekspektasi.",
                verify_command=f"Get-PnpDevice -InstanceId '{d.device_id}' | Format-List FriendlyName,Class,Service,Status",
            )
        )

    deduped: list[Finding] = []
    merge_findings(deduped, raw_findings)
    return deduped


def analyze_keystroke_dynamics(
    inter_keystroke_ms: list[float],
    *,
    cv_threshold: float = 0.15,
    min_samples: int = 12,
) -> dict[str, Any]:
    """Detect throttled/paced BadUSB injections via Inter-Keystroke Latency (IKL) variance.

    Based on SPIN 2021 (DOI: 10.1109/SPIN52536.2021.9566083): natural human typing
    exhibits higher timing variance (CV typically > 0.20), whereas scripted HID
    injectors—even when slowed down—exhibit tight mechanical regularity.
    """
    samples = [float(x) for x in inter_keystroke_ms if float(x) > 0]
    n = len(samples)
    if n < min_samples:
        return {
            "sample_count": n,
            "is_robotic_paced": False,
            "mean_ikl_ms": 0.0,
            "std_ikl_ms": 0.0,
            "cv": 0.0,
            "reason": f"Minimal {min_samples} interval ketikan diperlukan untuk analisis dinamika.",
        }

    mean_ms = sum(samples) / n
    variance = sum((x - mean_ms) ** 2 for x in samples) / n
    std_ms = math.sqrt(variance)
    cv = (std_ms / mean_ms) if mean_ms > 0 else 0.0
    is_robotic = cv < cv_threshold and mean_ms <= 350.0

    return {
        "sample_count": n,
        "is_robotic_paced": is_robotic,
        "mean_ikl_ms": round(mean_ms, 2),
        "std_ikl_ms": round(std_ms, 2),
        "cv": round(cv, 4),
        "reference_doi": "10.1109/SPIN52536.2021.9566083",
        "reason": (
            f"Ritme ketikan sangat seragam (CV={cv:.3f} < {cv_threshold}, rata-rata {mean_ms:.1f}ms) — indikasi injeksi skrip."
            if is_robotic
            else f"Varians ritme ketikan alami (CV={cv:.3f})."
        ),
    }


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1]
    try:
        dt = datetime.fromisoformat(text)
        return dt.replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


def correlate_hid_shell_window(
    devices: list[USBDevice],
    process_events: list[dict[str, str]],
    *,
    window_seconds: int = 15,
) -> list[Finding]:
    """Correlate HID arrival timestamps with shell process execution (DOI: 10.48550/arXiv.2302.04541)."""
    raw_findings: list[Finding] = []
    hid_devices = [d for d in devices if d.is_hid and d.allowlist_match is not True]

    for d in hid_devices:
        dev_dt = _parse_iso_dt(d.last_connected) or _parse_iso_dt(d.first_connected)
        if not dev_dt:
            continue
        for ev in process_events:
            proc_name = (ev.get("process_name") or "").strip().lower()
            if not any(s in proc_name for s in _SHELL_PROCS):
                continue
            ev_dt = _parse_iso_dt(ev.get("timestamp"))
            if not ev_dt:
                continue
            delta = (ev_dt - dev_dt).total_seconds()
            if 0 <= delta <= window_seconds:
                raw_findings.append(
                    Finding(
                        module="research_defenses",
                        title=f"Korelasi Kedatangan HID & Eksekusi Shell ({proc_name})",
                        description=(
                            f"Proses '{proc_name}' dieksekusi {delta:.1f} detik setelah perangkat HID "
                            f"'{d.friendly_name}' terhubung."
                        ),
                        risk_level=RiskLevel.CRITICAL,
                        confidence=ConfidenceLevel.CONFIRMED,
                        affected_object=d.device_id,
                        finding_type=FindingType.INDICATOR,
                        assessment_criteria=f"HID-to-shell temporal correlation <= {window_seconds}s (DOI: 10.48550/arXiv.2302.04541).",
                        data_source="PortWatch HID-Shell Temporal Correlator",
                        evidence=[
                            f"HID Device: {d.device_id} at {dev_dt.isoformat()}",
                            f"Shell Process: {proc_name} at {ev_dt.isoformat()} (delta={delta:.1f}s)",
                            f"CommandLine: {ev.get('command_line', '-')}",
                            "Reference DOI: 10.48550/arXiv.2302.04541",
                        ],
                        mitre_techniques=["T1200 (Hardware Additions)", "T1059 (Command and Scripting Interpreter)"],
                        potential_impact="Pola klasik BadUSB yang mengetikkan Win+R lalu menjalankan PowerShell/CMD dalam hitungan detik.",
                        recommendation="Segera isolasi perangkat HID tersebut dan periksa command line proses yang dijalankan.",
                        verify_command="Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 20 | Format-List TimeCreated,Message",
                    )
                )

    deduped: list[Finding] = []
    merge_findings(deduped, raw_findings)
    return deduped
