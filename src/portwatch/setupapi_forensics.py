"""Windows SetupAPI Forensic Log Parser (setupapi.dev.log).

Extracts immutable forensic evidence of first-time device installation,
driver INF file bindings, hardware installation failures, and historical device connection
timestamps directly from C:\\Windows\\INF\\setupapi.dev.log.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .logging_setup import get_logger

log = get_logger()

DEFAULT_SETUPAPI_LOG_PATH = Path(r"C:\Windows\INF\setupapi.dev.log")


@dataclass
class SetupapiDeviceEntry:
    device_instance_id: str
    install_start_time: str
    driver_inf_path: Optional[str] = None
    section_name: Optional[str] = None
    status: str = "SUCCESS"  # SUCCESS, FAILED
    error_code: Optional[str] = None
    raw_snippet: str = ""


class SetupapiForensicParser:
    """Parses setupapi.dev.log to extract detailed USB/HID installation history."""

    # Matches: >>>  [Device Install (Hardware initiated) - USB\VID_...&PID_...]
    ENTRY_HEADER_RE = re.compile(
        r"^>>>\s+\[Device Install \([^)]+\)\s+-\s+(?P<instance_id>[^\]]+)\]",
        re.MULTILINE,
    )
    # Matches: >>>  Section start 2026/04/12 14:22:01.123
    START_TIME_RE = re.compile(r"^>>>\s+Section start\s+(?P<start>[0-9/:\. ]+)", re.MULTILINE)
    # Matches: inf: Opened INF: 'C:\Windows\System32\DriverStore\...\input.inf'
    INF_FILE_RE = re.compile(r"inf:\s+Opened INF:\s+'(?P<inf>[^']+)'", re.IGNORECASE)
    # Matches: <<<  Section end ... [Exit status: SUCCESS]
    EXIT_STATUS_RE = re.compile(r"<<<\s+Section end.*\[Exit status: (?P<status>[^\]]+)\]", re.MULTILINE)

    @classmethod
    def parse_log_text(cls, log_text: str) -> list[SetupapiDeviceEntry]:
        """Parses raw text of setupapi.dev.log and returns structured device entries."""
        entries: list[SetupapiDeviceEntry] = []
        # Split by section delimiters
        raw_sections = log_text.split(">>>  [Device Install")
        if len(raw_sections) <= 1:
            return entries

        for raw_sec in raw_sections[1:]:
            full_sec = ">>>  [Device Install" + raw_sec

            header_match = cls.ENTRY_HEADER_RE.search(full_sec)
            if not header_match:
                continue
            instance_id = header_match.group("instance_id").strip()

            # Filter for USB/HID relevant records
            if not any(instance_id.upper().startswith(p) for p in ("USB\\", "HID\\", "USBSTOR\\")):
                continue

            start_match = cls.START_TIME_RE.search(full_sec)
            start_time = start_match.group("start").strip() if start_match else "UNKNOWN"

            inf_match = cls.INF_FILE_RE.search(full_sec)
            inf_path = inf_match.group("inf").strip() if inf_match else None

            exit_match = cls.EXIT_STATUS_RE.search(full_sec)
            exit_status = exit_match.group("status").strip() if exit_match else "SUCCESS"

            entries.append(
                SetupapiDeviceEntry(
                    device_instance_id=instance_id,
                    install_start_time=start_time,
                    driver_inf_path=inf_path,
                    status=exit_status,
                    error_code=None if "SUCCESS" in exit_status else exit_status,
                    raw_snippet=full_sec[:350],
                )
            )

        log.info("SetupapiForensicParser: Recovered %d device installation records.", len(entries))
        return entries

    @classmethod
    def parse_file(cls, path: Optional[Path] = None) -> list[SetupapiDeviceEntry]:
        """Safely reads and parses the setupapi.dev.log file."""
        target_path = path or DEFAULT_SETUPAPI_LOG_PATH
        if not target_path.exists():
            log.warning("SetupAPI log not found at %s (non-Windows or non-standard path).", target_path)
            return []
        try:
            # setupapi.dev.log is UTF-8 encoded with possible BOM
            content = target_path.read_text(encoding="utf-8", errors="replace")
            return cls.parse_log_text(content)
        except Exception as exc:
            log.warning("Could not read SetupAPI log %s: %s", target_path, exc)
            return []
