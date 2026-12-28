"""Post-Unplug Forensics & Process/User Attribution.

Recovers evidence of USB data transfers even after the physical drive has been
unplugged, by inspecting:
  1. Windows Recent LNK artifacts pointing to non-system drive letters (D:-Z:)
     outside fixed local disks, with bounded file scanning.
  2. Optional Security Event Log attribution (Event ID 4663 Object Access &
     4688 Process Creation for copy tools like robocopy/7z/powershell targeting
     removable paths), degrading gracefully if not elevated.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .logging_setup import get_logger
from .models import ConfidenceLevel, Finding, FindingType, RiskLevel, merge_findings

log = get_logger()

_LNK_DRIVE_PATH_RE = re.compile(r"([D-Zd-z]:\\[\x20-\x21\x23-\x3b\x3d\x3f-\x7b\x7d-\x7e]{2,180})")
_COPY_TOOLS = {"robocopy.exe", "xcopy.exe", "7z.exe", "7za.exe", "rar.exe", "powershell.exe", "pwsh.exe", "cmd.exe"}
_DATA_SOURCE = "Windows Recent LNK Artifacts + Security Event Log (4663/4688)"


@dataclass
class PostUnplugArtifact:
    source: str
    target_path: str
    username: str = "unknown"
    process_name: str = "unknown"
    timestamp: str = ""


def _get_fixed_drive_letters() -> set[str]:
    """Return uppercase drive letters (e.g. {'C', 'D'}) that are fixed/network/CDROM (not removable)."""
    fixed: set[str] = {"C"}
    if sys.platform != "win32":
        return fixed
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        bitmask = kernel32.GetLogicalDrives()
        for idx in range(26):
            if not (bitmask & (1 << idx)):
                continue
            letter = chr(65 + idx)
            dtype = kernel32.GetDriveTypeW(f"{letter}:\\")
            # 3 = DRIVE_FIXED, 4 = DRIVE_REMOTE, 5 = DRIVE_CDROM; 2 = DRIVE_REMOVABLE
            if dtype in (3, 4, 5):
                fixed.add(letter)
    except Exception:
        pass
    return fixed


def scan_recent_lnk_for_unplugged_drives(
    recent_dir: Optional[Path] = None,
    *,
    fixed_drives: Optional[set[str]] = None,
    max_files: int = 150,
) -> list[PostUnplugArtifact]:
    """Scan .lnk shortcuts for references to non-fixed (already unplugged or removable) drive paths."""
    if recent_dir is None:
        appdata = os.getenv("APPDATA", "")
        if not appdata:
            return []
        recent_dir = Path(appdata) / "Microsoft" / "Windows" / "Recent"

    if not recent_dir.exists():
        return []

    fixed = fixed_drives if fixed_drives is not None else _get_fixed_drive_letters()
    artifacts: list[PostUnplugArtifact] = []
    seen_paths: set[str] = set()
    scanned = 0

    try:
        for entry in os.scandir(recent_dir):
            if scanned >= max_files:
                break
            if not entry.name.lower().endswith(".lnk") or not entry.is_file():
                continue
            scanned += 1
            try:
                raw = Path(entry.path).read_bytes()
                # Extract ASCII/UTF-16LE embedded drive paths cleanly without external COM deps
                text_ascii = raw.decode("latin-1", errors="ignore")
                text_utf16 = raw.decode("utf-16-le", errors="ignore")
                for blob in (text_ascii, text_utf16):
                    for match in _LNK_DRIVE_PATH_RE.findall(blob):
                        drive_letter = match[0].upper()
                        if drive_letter in fixed:
                            continue
                        norm = match.strip()
                        if norm.lower() in seen_paths:
                            continue
                        seen_paths.add(norm.lower())
                        artifacts.append(
                            PostUnplugArtifact(
                                source=f"Recent LNK ({entry.name})",
                                target_path=norm,
                                username=os.getenv("USERNAME", "unknown"),
                                process_name="explorer.exe",
                            )
                        )
            except OSError:
                continue
    except OSError:
        return []

    return artifacts


def query_copy_process_attribution(
    *,
    use_mock: bool = False,
    max_events: int = 30,
) -> tuple[list[PostUnplugArtifact], Optional[str]]:
    """Query Security Event Log (4688/4663) for process/user attribution on removable paths."""
    if use_mock:
        return [
            PostUnplugArtifact(
                source="Security Event 4688 (Mock)",
                target_path="E:\\backup_db.7z",
                username="CORP\\budi.santoso",
                process_name="robocopy.exe",
                timestamp="2026-12-28T03:00:00",
            )
        ], None

    if sys.platform != "win32":
        return [], "Non-Windows platform: Security Event Log unavailable."

    ps_cmd = (
        f"Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4688,4663}} -MaxEvents {int(max_events)} "
        "-ErrorAction Stop | Select-Object Id,TimeCreated,Message | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if proc.returncode != 0:
            err = (proc.stderr or "").strip() or "Security Event Log inaccessible (requires elevation/audit policy)."
            return [], err
        raw = (proc.stdout or "").strip()
        if not raw:
            return [], None
        parsed = json.loads(raw)
        rows = parsed if isinstance(parsed, list) else [parsed]
        fixed = _get_fixed_drive_letters()
        results: list[PostUnplugArtifact] = []
        for r in rows:
            msg = str(r.get("Message") or "")
            paths = _LNK_DRIVE_PATH_RE.findall(msg)
            non_fixed = [p for p in paths if p[0].upper() not in fixed]
            if not non_fixed:
                continue
            proc_name = "unknown"
            low_msg = msg.lower()
            for tool in _COPY_TOOLS:
                if tool in low_msg:
                    proc_name = tool
                    break
            results.append(
                PostUnplugArtifact(
                    source=f"Security Event {r.get('Id')}",
                    target_path=non_fixed[0],
                    process_name=proc_name,
                    timestamp=str(r.get("TimeCreated") or ""),
                )
            )
        return results, None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return [], str(exc)


def query_usn_journal_status(drive_letter: str = "C:", *, use_mock: bool = False) -> tuple[Optional[str], Optional[str]]:
    """Read-only check of NTFS USN Change Journal availability for DFIR readiness."""
    if use_mock:
        return f"USN Journal aktif pada {drive_letter} (UsnJournalId=0x01DB0000)", None
    if sys.platform != "win32":
        return None, "Non-Windows platform: USN Journal unavailable."
    try:
        proc = subprocess.run(
            ["fsutil", "usn", "queryjournal", drive_letter],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip() or "USN Journal requires elevation."
            return None, err
        first_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][:3]
        return f"USN Journal aktif pada {drive_letter}: " + " | ".join(first_lines), None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def read_usn_journal_recent_records(
    drive_letter: str = "C:",
    *,
    max_lines: int = 40,
    use_mock: bool = False,
) -> tuple[list[str], Optional[str]]:
    """Read-only summary of recent NTFS USN Journal records (requires elevation on Windows)."""
    if use_mock:
        return [f"USN Mock: FileCreate|Close {drive_letter}\\export_data.zip"], None
    if sys.platform != "win32":
        return [], "Non-Windows platform: USN Journal unavailable."
    try:
        proc = subprocess.run(
            ["fsutil", "usn", "readjournal", drive_letter, "csv"],
            capture_output=True,
            text=True,
            timeout=6,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip() or "USN readjournal requires Administrator."
            return [], err
        lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        return lines[-max_lines:], None
    except (OSError, subprocess.SubprocessError) as exc:
        return [], str(exc)


def analyze_post_unplug_forensics(
    *,
    recent_dir: Optional[Path] = None,
    fixed_drives: Optional[set[str]] = None,
    use_mock: bool = False,
) -> tuple[list[Finding], Optional[str]]:
    """Run post-unplug LNK + Security process attribution analysis."""
    lnk_hits = scan_recent_lnk_for_unplugged_drives(recent_dir=recent_dir, fixed_drives=fixed_drives)
    proc_hits, access_note = query_copy_process_attribution(use_mock=use_mock)
    usn_info, usn_note = query_usn_journal_status("C:", use_mock=use_mock)
    if usn_note and not access_note:
        access_note = usn_note

    raw_findings: list[Finding] = []
    if lnk_hits:
        sample = ", ".join(a.target_path for a in lnk_hits[:5])
        raw_findings.append(
            Finding(
                module="post_unplug_forensics",
                title="Jejak Akses File Drive Eksternal Pasca-Cabut (Recent LNK)",
                description=(
                    f"Ditemukan {len(lnk_hits)} pintasan Recent LNK yang merujuk ke path drive non-tetap "
                    f"(kemungkinan flashdisk/drive yang sudah dicabut): {sample}"
                ),
                risk_level=RiskLevel.MEDIUM,
                confidence=ConfidenceLevel.LIKELY,
                affected_object=lnk_hits[0].target_path[:3],
                finding_type=FindingType.INDICATOR,
                assessment_criteria="Recent .lnk metadata references non-fixed drive letter.",
                data_source=_DATA_SOURCE,
                evidence=[f"{a.source}: {a.target_path} (User: {a.username})" for a in lnk_hits[:8]] + ([usn_info] if usn_info else []),
                mitre_techniques=["T1052.001 (Exfiltration over USB)"],
                potential_impact="Menunjukkan file pada media eksternal pernah dibuka/diakses meskipun perangkat USB sudah dicabut.",
                recommendation="Audit riwayat folder Recent pengguna dan cocokkan waktu koneksi USB pada SetupAPI / Event Log.",
                verify_command="Get-ChildItem \"$env:APPDATA\\Microsoft\\Windows\\Recent\\*.lnk\" | Sort-Object LastWriteTime -Descending | Select-Object -First 15 Name,LastWriteTime",
            )
        )

    if proc_hits:
        sample = ", ".join(f"{a.process_name} -> {a.target_path}" for a in proc_hits[:4])
        raw_findings.append(
            Finding(
                module="post_unplug_forensics",
                title="Atribusi Proses/User pada Aktivitas Media Eksternal (Event 4688/4663)",
                description=f"Terdeteksi aktivitas proses/user terhadap path media eksternal: {sample}",
                risk_level=RiskLevel.HIGH,
                confidence=ConfidenceLevel.CONFIRMED,
                affected_object=proc_hits[0].target_path,
                finding_type=FindingType.INDICATOR,
                assessment_criteria="Security Event 4688/4663 references non-fixed drive path.",
                data_source=_DATA_SOURCE,
                evidence=[
                    f"{a.source} | User={a.username} | Process={a.process_name} | Path={a.target_path}"
                    for a in proc_hits[:8]
                ],
                mitre_techniques=["T1052.001 (Exfiltration over USB)"],
                potential_impact="Memberikan atribusi langsung akun user dan proses yang menyalin data ke media removable.",
                recommendation="Verifikasi legitimasi proses dan akun user terkait; periksa arsip/file yang disalin.",
                verify_command="Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,4663} -MaxEvents 20 | Format-List TimeCreated,Id,Message",
            )
        )

    deduped: list[Finding] = []
    merge_findings(deduped, raw_findings)
    return deduped, access_note
