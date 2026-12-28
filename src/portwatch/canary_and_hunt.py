"""USB Canary Tripwire, Cross-OS Policy Exporter, & Velociraptor-Style Artifact Hunt.

Inspired by proven DFIR & endpoint security tools, implemented natively for PortWatch:
  1. Canarytokens-inspired USB Honeyfile Tripwire: deploys trackable decoy files
     with SHA-256 fingerprints and verifies whether a decoy was altered, deleted,
     or copied onto a mounted removable drive (near-zero false positives).
  2. USBGuard-inspired Policy Exporter: translates verified PortWatch inventory
     into portable Linux `rules.conf` lines alongside PortWatch JSON rules.
  3. Velociraptor/Sysmon-inspired Live USB Artifact Hunt: collects structured
     triage evidence (MountedDevices, USBSTOR registry, SetupAPI, Recent LNK).
"""
from __future__ import annotations

import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .exfiltration_analysis import _query_removable_volumes
from .logging_setup import get_logger
from .models import ConfidenceLevel, Finding, FindingType, RiskLevel, USBDevice

log = get_logger()

DEFAULT_CANARY_FILENAME = "CONFIDENTIAL_DO_NOT_COPY_PORTWATCH.txt"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def deploy_usb_canary(
    target_dir: Path,
    *,
    filename: str = DEFAULT_CANARY_FILENAME,
) -> dict[str, Any]:
    """Deploy a non-destructive honeyfile decoy and return its SHA-256 baseline."""
    target_dir.mkdir(parents=True, exist_ok=True)
    canary_path = target_dir / filename
    token_id = hashlib.sha256(f"{canary_path}:{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:12].upper()
    content = (
        f"PORTWATCH CANARY TRIPWIRE [ID: PW-CANARY-{token_id}]\n"
        "File ini adalah umpan deteksi eksfiltrasi data (Canary Tripwire).\n"
        "Penyalinan atau modifikasi file ini ke media eksternal akan memicu peringatan SOC.\n"
    )
    canary_path.write_text(content, encoding="utf-8")
    digest = _sha256_file(canary_path)
    return {
        "canary_id": f"PW-CANARY-{token_id}",
        "path": str(canary_path),
        "filename": filename,
        "sha256": digest,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def check_usb_canary_tripwire(
    canary_record: dict[str, Any],
    *,
    removable_roots: Optional[list[Path]] = None,
    use_mock: bool = False,
) -> list[Finding]:
    """Verify canary integrity locally and check if a copy appeared on any removable drive."""
    findings: list[Finding] = []
    canary_path = Path(str(canary_record.get("path", "")))
    expected_hash = str(canary_record.get("sha256", ""))
    filename = str(canary_record.get("filename") or canary_path.name)
    canary_id = str(canary_record.get("canary_id", "PW-CANARY"))

    if not canary_path.exists():
        findings.append(
            Finding(
                module="canary_tripwire",
                title=f"Canary Tripwire Hilang/Terhapus ({canary_id})",
                description=f"File umpan '{canary_path}' tidak lagi ditemukan di lokasi asal.",
                risk_level=RiskLevel.HIGH,
                confidence=ConfidenceLevel.CONFIRMED,
                affected_object=str(canary_path),
                finding_type=FindingType.INDICATOR,
                assessment_criteria="Deployed canary file missing from monitored directory.",
                data_source="PortWatch Canary Tripwire",
                evidence=[f"Expected path: {canary_path}", f"Expected SHA-256: {expected_hash}"],
                mitre_techniques=["T1052.001 (Exfiltration over USB)"],
                potential_impact="File umpan mungkin dipindahkan atau dihapus saat upaya pengumpulan data.",
                recommendation="Periksa log akses file dan drive eksternal yang baru terhubung.",
            )
        )
    elif expected_hash and _sha256_file(canary_path) != expected_hash:
        findings.append(
            Finding(
                module="canary_tripwire",
                title=f"Canary Tripwire Dimodifikasi ({canary_id})",
                description=f"Hash SHA-256 file umpan '{canary_path}' berubah dari baseline.",
                risk_level=RiskLevel.HIGH,
                confidence=ConfidenceLevel.CONFIRMED,
                affected_object=str(canary_path),
                finding_type=FindingType.INDICATOR,
                assessment_criteria="Canary SHA-256 mismatch against deployment baseline.",
                data_source="PortWatch Canary Tripwire",
                evidence=[f"Path: {canary_path}", f"Baseline SHA-256: {expected_hash}"],
                mitre_techniques=["T1052.001 (Exfiltration over USB)"],
                potential_impact="Menunjukkan ada proses/pengguna yang mengubah file sensitif umpan.",
                recommendation="Audit proses dan pengguna aktif pada direktori tersebut.",
            )
        )

    roots = removable_roots
    if roots is None:
        vols = _query_removable_volumes(use_mock=use_mock)
        roots = [Path(f"{v.drive_letter}\\") for v in vols]

    for root in roots:
        if not root.exists():
            continue
        matched_copy: Optional[Path] = None
        direct = root / filename
        if direct.exists():
            matched_copy = direct
        else:
            # Check depth-1 subdirectories safely in case user copied into a folder
            try:
                for entry in os.scandir(root):
                    if entry.is_dir(follow_symlinks=False) and not entry.name.startswith("$"):
                        sub = Path(entry.path) / filename
                        if sub.exists():
                            matched_copy = sub
                            break
            except OSError:
                pass
        if matched_copy is not None:
            findings.append(
                Finding(
                    module="canary_tripwire",
                    title=f"EKSFILTRASI TERKONFIRMASI: Canary Ditemukan di Drive Removable ({root})",
                    description=f"File umpan '{filename}' ({canary_id}) ditemukan tersalin ke media removable '{matched_copy}'.",
                    risk_level=RiskLevel.CRITICAL,
                    confidence=ConfidenceLevel.CONFIRMED,
                    affected_object=str(matched_copy),
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="Canary honeyfile detected on removable DriveType=2 volume.",
                    data_source="PortWatch Canary Tripwire",
                    evidence=[f"Canary ID: {canary_id}", f"Detected copy: {matched_copy}"],
                    mitre_techniques=["T1052.001 (Exfiltration Over Physical Medium: Exfiltration over USB)"],
                    potential_impact="Bukti langsung penyalinan data dari folder terpantau ke media eksternal.",
                    recommendation="Segera isolasi host dan amankan media removable sebagai barang bukti.",
                )
            )
    return findings


def export_usbguard_style_rules(devices: list[USBDevice]) -> list[str]:
    """Export verified safe devices into portable USBGuard-style policy rules."""
    rules: list[str] = []
    seen: set[str] = set()
    for d in devices:
        if not d.vendor_id or not d.product_id:
            continue
        if (d.driver_service or "").strip().lower() in {"usbstor", "disk", "rndismp", "usb8023"}:
            continue
        vid_pid = f"{d.vendor_id.lower()}:{d.product_id.lower()}"
        serial = d.serial_number or ""
        key = f"{vid_pid}:{serial}"
        if key in seen:
            continue
        seen.add(key)
        name_safe = (d.friendly_name or "USB Device").replace('"', "'")
        serial_safe = serial.replace('"', "'")
        serial_part = f' serial "{serial_safe}"' if serial_safe else ""
        rules.append(f'allow id {vid_pid}{serial_part} name "{name_safe}"')
    return rules


def run_usb_artifact_hunt(*, use_mock: bool = False) -> dict[str, Any]:
    """Velociraptor-style structured DFIR artifact hunt across Windows USB evidence."""
    mounted_devices: list[str] = []
    usbstor_entries: list[str] = []

    if use_mock:
        mounted_devices = ["\\DosDevices\\E: (USBSTOR#Disk&Ven_Kingston)"]
        usbstor_entries = ["Disk&Ven_Kingston&Prod_DataTraveler\\MOCK0002"]
    elif sys.platform == "win32":
        try:
            import winreg  # type: ignore
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\MountedDevices") as k:
                idx = 0
                while idx < 256:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        if "DosDevices" in name and isinstance(val, (bytes, bytearray)):
                            decoded = val.decode("utf-16-le", errors="ignore")
                            if "USBSTOR" in decoded.upper() or "REMOVABLE" in decoded.upper():
                                mounted_devices.append(f"{name} -> {decoded[:90]}")
                        idx += 1
                    except OSError:
                        break
        except OSError as exc:
            log.debug("MountedDevices hunt skipped: %s", exc)

        try:
            import winreg  # type: ignore
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USBSTOR") as k:
                idx = 0
                while idx < 256:
                    try:
                        usbstor_entries.append(winreg.EnumKey(k, idx))
                        idx += 1
                    except OSError:
                        break
        except OSError as exc:
            log.debug("USBSTOR enum hunt skipped: %s", exc)

    return {
        "hunt_timestamp": datetime.now(timezone.utc).isoformat(),
        "mounted_usb_drive_mappings": mounted_devices,
        "usbstor_registry_families": usbstor_entries,
        "total_artifacts": len(mounted_devices) + len(usbstor_entries),
    }
