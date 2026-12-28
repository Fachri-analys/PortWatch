"""USB Data Exfiltration & Suspicious Activity Analysis.

Detects high-signal indicators of unauthorized data transfer or covert USB
channels with low false-positive rates:
  1. Active (Status=OK) unallowlisted Mass Storage / MTP devices correlated
     with Removable Storage Write-Block policy status (skips historical
     disconnected entries and skips storage when Write-Block is enforced,
     unless actual file writes are observed).
  2. Mounted removable volumes (DriveType=2) with recent file writes/copies
     (checked via mtime & ctime, ignoring OS/office temp metadata) or
     sensitive archive/database/credential extensions.
  3. Active covert USB network/serial channels (RNDIS / CDC Serial) outside
     allowlist.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .logging_setup import get_logger
from .models import (
    ConfidenceLevel,
    ControlCheckResult,
    ControlStatus,
    Finding,
    FindingType,
    RiskLevel,
    USBDevice,
    merge_findings,
)

log = get_logger()

STORAGE_SERVICES = {"usbstor", "disk", "sffdisk", "sffp_mmc", "wudfwpdmtp"}
RNDIS_SERVICES = {"rndismp", "usb8023", "rndis"}
SERIAL_SERVICES = {"usbser"}
COVERT_CHANNEL_SERVICES = RNDIS_SERVICES | SERIAL_SERVICES

SENSITIVE_EXTENSIONS = {
    ".zip", ".7z", ".rar", ".tar", ".gz",
    ".sql", ".db", ".sqlite", ".mdb", ".accdb",
    ".csv", ".xlsx", ".xls", ".docx", ".pdf", ".pptx",
    ".pem", ".key", ".pfx", ".p12", ".kdbx", ".pst",
}

IGNORED_FILENAMES = {
    "desktop.ini", "thumbs.db", ".ds_store", "indexervolumeguid", "wpsettings.dat",
}
IGNORED_SUFFIXES = {".tmp", ".bak", ".lnk"}
IGNORED_PREFIXES = ("~$", "._", "$")

_EXFIL_DATA_SOURCE = "Windows PnP Registry + Win32_LogicalDisk + GPO Removable Storage Policy"


@dataclass
class RemovableVolumeInfo:
    drive_letter: str
    volume_name: str
    size_bytes: int
    free_bytes: int


def _is_write_block_enforced(control_checks: Optional[list[ControlCheckResult]]) -> Optional[bool]:
    if not control_checks:
        return None
    for c in control_checks:
        name_low = (c.control_name or "").lower()
        if "removable storage" in name_low or "write" in name_low or "usbstor" in name_low:
            if c.status == ControlStatus.PASS:
                return True
            if c.status == ControlStatus.FAIL:
                return False
    return None


def _is_ignored_artifact(filename: str) -> bool:
    low = filename.lower()
    if low in IGNORED_FILENAMES:
        return True
    if low.startswith(IGNORED_PREFIXES):
        return True
    return Path(low).suffix in IGNORED_SUFFIXES


def _query_removable_volumes(use_mock: bool = False) -> list[RemovableVolumeInfo]:
    """Query mounted removable drives (DriveType=2) on Windows, safely."""
    if use_mock:
        return [
            RemovableVolumeInfo(
                drive_letter="E:",
                volume_name="USB_TRANSFER",
                size_bytes=32_000_000_000,
                free_bytes=28_500_000_000,
            )
        ]
    if sys.platform != "win32":
        return []

    # Fast native Win32 path (< 2ms, zero PowerShell subprocess overhead)
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        bitmask = kernel32.GetLogicalDrives()
        volumes: list[RemovableVolumeInfo] = []
        for idx in range(26):
            if not (bitmask & (1 << idx)):
                continue
            letter = f"{chr(65 + idx)}:"
            root = f"{letter}\\"
            if kernel32.GetDriveTypeW(root) != 2:  # DRIVE_REMOVABLE
                continue
            vol_buf = ctypes.create_unicode_buffer(261)
            kernel32.GetVolumeInformationW(root, vol_buf, 261, None, None, None, None, 0)
            volumes.append(
                RemovableVolumeInfo(
                    drive_letter=letter,
                    volume_name=vol_buf.value or "NO_LABEL",
                    size_bytes=0,
                    free_bytes=0,
                )
            )
        return volumes
    except Exception as exc:
        log.debug("Native Win32 removable drive query failed, falling back to PowerShell: %s", exc)

    ps_cmd = (
        "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | "
        "Select-Object DeviceID,VolumeName,Size,FreeSpace | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0 or not raw:
            return []
        parsed = json.loads(raw)
        rows = parsed if isinstance(parsed, list) else [parsed]
        volumes: list[RemovableVolumeInfo] = []
        for r in rows:
            if not isinstance(r, dict) or not r.get("DeviceID"):
                continue
            volumes.append(
                RemovableVolumeInfo(
                    drive_letter=str(r["DeviceID"]),
                    volume_name=str(r.get("VolumeName") or "NO_LABEL"),
                    size_bytes=int(r.get("Size") or 0),
                    free_bytes=int(r.get("FreeSpace") or 0),
                )
            )
        return volumes
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        log.debug("Removable volume query failed: %s", exc)
        return []


def _scan_recent_files(
    root_path: Path,
    *,
    recent_minutes: int = 60,
    max_depth: int = 2,
    max_files: int = 200,
) -> tuple[list[str], list[str]]:
    """Bounded read-only scan for recently written/copied files on a removable drive."""
    cutoff = time.time() - (recent_minutes * 60)
    recent_files: list[str] = []
    sensitive_files: list[str] = []
    visited = 0

    def _walk(current: Path, depth: int) -> None:
        nonlocal visited
        if depth > max_depth or visited >= max_files:
            return
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if visited >= max_files:
                        return
                    if entry.name.startswith("$") or entry.name == "System Volume Information":
                        continue
                    visited += 1
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            _walk(Path(entry.path), depth + 1)
                        elif entry.is_file(follow_symlinks=False):
                            if _is_ignored_artifact(entry.name):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            # Check both mtime and ctime because Windows file copies to USB
                            # often preserve original mtime while updating ctime on the target volume.
                            if max(st.st_mtime, st.st_ctime) >= cutoff:
                                rel = str(Path(entry.path))
                                recent_files.append(rel)
                                if Path(entry.name).suffix.lower() in SENSITIVE_EXTENSIONS:
                                    sensitive_files.append(rel)
                    except OSError:
                        continue
        except OSError:
            return

    _walk(root_path, 0)
    return recent_files, sensitive_files


def analyze_suspicious_exfiltration(
    devices: list[USBDevice],
    control_checks: Optional[list[ControlCheckResult]] = None,
    *,
    use_mock: bool = False,
    recent_minutes: int = 60,
) -> list[Finding]:
    """Analyze active USB devices & removable drives for high-impact exfiltration risk."""
    raw_findings: list[Finding] = []
    write_blocked = _is_write_block_enforced(control_checks)

    # 1. Check ONLY active (Status == OK) unallowlisted Mass Storage / MTP / Covert devices
    has_active_storage = False
    for dev in devices:
        is_active = (dev.status or "").strip().upper() == "OK"
        if not is_active or dev.allowlist_match is True:
            continue

        svc = (dev.driver_service or "").strip().lower()
        is_storage = svc in STORAGE_SERVICES or "usbstor" in (dev.device_id or "").lower()
        is_rndis = svc in RNDIS_SERVICES
        is_serial = svc in SERIAL_SERVICES

        if is_storage:
            has_active_storage = True
            # Low false-positive rule: if GPO Write-Block is confirmed PASS, skip passive storage
            # presence alert (real bypasses will still be caught by section 2 file-write inspection).
            if write_blocked is True:
                continue

            risk = RiskLevel.HIGH if write_blocked is False else RiskLevel.MEDIUM
            conf = ConfidenceLevel.CONFIRMED if write_blocked is False else ConfidenceLevel.LIKELY
            policy_note = (
                "Kebijakan Removable Storage Write-Block TIDAK aktif (port writable)."
                if write_blocked is False
                else "Status kebijakan Write-Block belum tervalidasi dan perangkat tidak ada di allowlist."
            )
            f = Finding(
                module="exfiltration_analysis",
                title=f"Potensi Eksfiltrasi Data via Media Penyimpanan USB ({dev.friendly_name})",
                description=(
                    f"Perangkat penyimpanan aktif '{dev.friendly_name}' (VID:PID {dev.vendor_id}:{dev.product_id}, "
                    f"Service: {dev.driver_service or 'USBSTOR'}) terhubung di luar allowlist. {policy_note}"
                ),
                risk_level=risk,
                confidence=conf,
                affected_object=dev.device_id,
                finding_type=FindingType.INDICATOR,
                assessment_criteria="Active USB storage (Status=OK), not in allowlist, and Write-Block not enforced.",
                data_source=_EXFIL_DATA_SOURCE,
                evidence=[
                    f"Device ID: {dev.device_id}",
                    f"Driver Service: {dev.driver_service or 'USBSTOR'}",
                    f"Status: {dev.status} | Allowlist Match: {dev.allowlist_match}",
                    policy_note,
                ],
                mitre_techniques=["T1052.001 (Exfiltration Over Physical Medium: Exfiltration over USB)"],
                potential_impact="Media penyimpanan eksternal yang aktif dan writable memungkinkan penyalinan data sensitif langsung keluar host tanpa terdeteksi DLP jaringan.",
                recommendation=(
                    "1. Verifikasi kepemilikan perangkat dan nomor tiket persetujuan.\n"
                    "2. Aktifkan GPO Deny_Write untuk Removable Storage atau blokir driver USBSTOR.\n"
                    "3. Periksa file yang baru disalin pada drive tujuan sebelum mencabut perangkat."
                ),
                verify_command=f"Get-PnpDevice -InstanceId '{dev.device_id}' | Format-List FriendlyName,Status,Service,Class",
            )
            raw_findings.append(f)
            log.warning(
                "[EXFIL-ALERT][%s] %s | VID:PID=%s:%s | Status=%s",
                risk.value.upper(), f.title, dev.vendor_id, dev.product_id, dev.status,
            )

        if is_rndis or is_serial:
            risk = RiskLevel.HIGH if is_rndis else RiskLevel.MEDIUM
            conf = ConfidenceLevel.LIKELY if is_rndis else ConfidenceLevel.POSSIBLE
            channel_label = "RNDIS Network" if is_rndis else "USB Serial"
            verify_cmd = (
                "Get-NetAdapter | Where-Object {$_.InterfaceDescription -match 'RNDIS|Remote NDIS'} | Format-List Name,Status,InterfaceDescription"
                if is_rndis
                else f"Get-PnpDevice -InstanceId '{dev.device_id}' | Select-Object Status,Class,FriendlyName,Service"
            )
            f = Finding(
                module="exfiltration_analysis",
                title=f"Kanal {channel_label} USB Mencurigakan ({dev.friendly_name})",
                description=(
                    f"Perangkat aktif '{dev.friendly_name}' menggunakan driver komunikasi '{dev.driver_service}' "
                    f"({channel_label}) di luar allowlist, yang dapat dipakai sebagai kanal eksfiltrasi atau C2."
                ),
                risk_level=risk,
                confidence=conf,
                affected_object=dev.device_id,
                finding_type=FindingType.INDICATOR,
                assessment_criteria=f"Active {channel_label} driver ({dev.driver_service}) outside allowlist.",
                data_source=_EXFIL_DATA_SOURCE,
                evidence=[
                    f"Device ID: {dev.device_id}",
                    f"Driver Service: {dev.driver_service}",
                    f"Allowlist Match: {dev.allowlist_match}",
                ],
                mitre_techniques=["T1052.001 (Exfiltration over USB)", "T1200 (Hardware Additions)"],
                potential_impact="Adaptor RNDIS atau USB Serial yang tidak dikenal dapat mem-bypass firewall host dengan membuat antarmuka jaringan baru atau kanal serial.",
                recommendation="Putuskan perangkat jika tidak diotorisasi, nonaktifkan antarmuka terkait pada Device Manager, dan audit log koneksi jaringan terbaru.",
                verify_command=verify_cmd,
            )
            raw_findings.append(f)
            log.warning("[EXFIL-ALERT][%s] %s | Service=%s", risk.value.upper(), f.title, dev.driver_service)

    # 2. Check mounted removable volumes & recent file write activity
    volumes = _query_removable_volumes(use_mock=use_mock)
    for vol in volumes:
            recent_files: list[str] = []
            sensitive_files: list[str] = []
            if use_mock:
                recent_files = [f"{vol.drive_letter}\\export_pelanggan.zip", f"{vol.drive_letter}\\rekap_keuangan.xlsx"]
                sensitive_files = list(recent_files)
            else:
                root = Path(f"{vol.drive_letter}\\")
                if root.exists():
                    recent_files, sensitive_files = _scan_recent_files(root, recent_minutes=recent_minutes)

            # Impact filter: flag if any sensitive file was written OR >= 2 non-metadata files were written
            if sensitive_files or len(recent_files) >= 2:
                is_crit = bool(sensitive_files)
                risk = RiskLevel.CRITICAL if is_crit else RiskLevel.HIGH
                sample = ", ".join(Path(p).name for p in (sensitive_files or recent_files)[:5])
                f = Finding(
                    module="exfiltration_analysis",
                    title=f"Aktivitas Penulisan File Baru di Drive Removable {vol.drive_letter} ({vol.volume_name})",
                    description=(
                        f"Terdeteksi {len(recent_files)} file ditulis/disalin dalam {recent_minutes} menit terakhir "
                        f"pada drive {vol.drive_letter} ({vol.volume_name}), termasuk {len(sensitive_files)} file arsip/dokumen sensitif ({sample})."
                    ),
                    risk_level=risk,
                    confidence=ConfidenceLevel.CONFIRMED,
                    affected_object=f"{vol.drive_letter} ({vol.volume_name})",
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria=(
                        f"Removable DriveType=2 shows {len(recent_files)} recent writes "
                        f"({len(sensitive_files)} sensitive extensions) within {recent_minutes}m."
                    ),
                    data_source=_EXFIL_DATA_SOURCE,
                    evidence=[
                        f"Drive: {vol.drive_letter} | Label: {vol.volume_name}",
                        f"File ditulis ({recent_minutes}m): {len(recent_files)} | Sensitif/Arsip: {len(sensitive_files)}",
                        f"Contoh file: {sample}",
                    ],
                    mitre_techniques=["T1052.001 (Exfiltration Over Physical Medium: Exfiltration over USB)"],
                    potential_impact="Penulisan file arsip, database, atau dokumen baru ke media removable dalam jendela waktu singkat adalah indikator kuat penyalinan data keluar perangkat.",
                    recommendation=(
                        "1. Segera amankan media removable sebagai barang bukti dan catat hash SHA-256 file terkait.\n"
                        "2. Periksa riwayat akses file pengguna dan aktifkan kontrol DLP / Deny_Write."
                    ),
                    verify_command=(
                        f"Get-ChildItem -Path '{vol.drive_letter}\\' -File -ErrorAction SilentlyContinue | "
                        "Sort-Object LastWriteTime -Descending | Select-Object -First 20 Name,Length,LastWriteTime"
                    ),
                )
                raw_findings.append(f)
                log.warning(
                    "[EXFIL-ALERT][%s] Drive %s (%s): %d file baru (%d sensitif): %s",
                    risk.value.upper(), vol.drive_letter, vol.volume_name, len(recent_files), len(sensitive_files), sample,
                )

    deduped: list[Finding] = []
    merge_findings(deduped, raw_findings)
    return deduped
