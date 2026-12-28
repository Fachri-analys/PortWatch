"""Hardware Emulation Integration for PortWatch.

Supports BadUSB / Rubber Ducky hardware profiling for authorized physical security
testing, targeting microcontroller boards (ESP32-S3, LilyGO T-Dongle-S3, Teensy).

Design principles:
- Benign, defensive testing only: Parses, analyzes, and lints DuckyScript payloads.
- Calculates key injection velocity metrics (KPM / burst rate) to aid detection engineering.
- Generates microcontroller descriptor profiles and benign proof-of-concept markers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class TargetPlatform(str, Enum):
    ESP32_S3 = "esp32-s3"
    LILYGO_T_DONGLE_S3 = "lilygo-t-dongle-s3"
    TEENSY_4X = "teensy-4x"
    GENERIC_MICROCONTROLLER = "generic-mcu"


@dataclass
class MicrocontrollerProfile:
    platform: TargetPlatform
    board_name: str
    default_vid: str
    default_pid: str
    usb_mode: str  # "TinyUSB", "Native-OTG", "CDC+HID"
    has_sd_storage: bool = False
    notes: str = ""


# Standard factory hardware profiles for common physical engagement boards
BOARD_PROFILES: dict[TargetPlatform, MicrocontrollerProfile] = {
    TargetPlatform.ESP32_S3: MicrocontrollerProfile(
        platform=TargetPlatform.ESP32_S3,
        board_name="Espressif ESP32-S3 DevKit",
        default_vid="303A",
        default_pid="1001",
        usb_mode="TinyUSB (CDC + JTAG/HID)",
        has_sd_storage=False,
        notes="Dual Type-C / native USB OTG peripheral controller.",
    ),
    TargetPlatform.LILYGO_T_DONGLE_S3: MicrocontrollerProfile(
        platform=TargetPlatform.LILYGO_T_DONGLE_S3,
        board_name="LilyGO T-Dongle-S3 (ESP32-S3)",
        default_vid="303A",
        default_pid="0002",
        usb_mode="TinyUSB (Composite HID Keyboard + Mass Storage)",
        has_sd_storage=True,
        notes="USB-A form-factor dongle with integrated TF/MicroSD slot & LCD.",
    ),
    TargetPlatform.TEENSY_4X: MicrocontrollerProfile(
        platform=TargetPlatform.TEENSY_4X,
        board_name="PJRC Teensy 4.0 / 4.1",
        default_vid="16C0",
        default_pid="0483",
        usb_mode="Native USB (Teensyduino Keyboard/Mouse)",
        has_sd_storage=True,
        notes="ARM Cortex-M7 high-speed USB device controller.",
    ),
}


@dataclass
class DuckyInstruction:
    line_number: int
    command: str
    argument: str
    estimated_delay_ms: int = 10


@dataclass
class ScriptAnalysisResult:
    total_instructions: int
    string_characters_count: int
    total_estimated_time_ms: int
    burst_speed_kpm: float  # Keystrokes Per Minute
    is_superhuman_speed: bool
    commands_used: list[str]
    potential_risk_indicators: list[str] = field(default_factory=list)


class DuckyScriptAnalyzer:
    """Parses and analyzes DuckyScript syntax for security assessment and telemetry validation."""

    KNOWN_COMMANDS = {
        "REM", "DELAY", "STRING", "ENTER", "GUI", "WINDOWS", "CTRL", "CONTROL",
        "ALT", "SHIFT", "CAPSLOCK", "TAB", "ESCAPE", "DOWN", "UP", "LEFT",
        "RIGHT", "SPACE", "BACKSPACE", "DELETE", "REPEAT",
    }

    @classmethod
    def parse(cls, script_text: str) -> list[DuckyInstruction]:
        instructions: list[DuckyInstruction] = []
        lines = script_text.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            parts = stripped.split(maxsplit=1)
            cmd = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""

            # Estimate delay
            delay_ms = 10
            if cmd == "DELAY":
                try:
                    delay_ms = int(arg)
                except ValueError:
                    delay_ms = 100
            elif cmd == "STRING":
                # Average firmware injects strings at ~5-15ms per character
                delay_ms = max(len(arg) * 12, 10)

            instructions.append(
                DuckyInstruction(
                    line_number=idx,
                    command=cmd,
                    argument=arg,
                    estimated_delay_ms=delay_ms,
                )
            )

        return instructions

    @classmethod
    def analyze(cls, script_text: str) -> ScriptAnalysisResult:
        instructions = cls.parse(script_text)
        total_time_ms = 0
        total_chars = 0
        commands_seen: set[str] = set()
        risks: list[str] = []

        for inst in instructions:
            commands_seen.add(inst.command)
            total_time_ms += inst.estimated_delay_ms

            if inst.command == "STRING":
                total_chars += len(inst.argument)

                # Heuristic keyword inspection for detection rule testing
                lower_arg = inst.argument.lower()
                if any(k in lower_arg for k in ("powershell", "cmd.exe", "wscript", "certutil", "bitsadmin")):
                    risks.append(f"Line {inst.line_number}: Invokes system shell/interpreter ('{inst.argument[:30]}...')")
                if any(k in lower_arg for k in ("http://", "https://", "ftp://")):
                    risks.append(f"Line {inst.line_number}: Contains external URL pattern")
                if "hidden" in lower_arg or "-w 1" in lower_arg or "-windowstyle hidden" in lower_arg:
                    risks.append(f"Line {inst.line_number}: Window evasion / hiding parameter detected")

        # Calculate Keystrokes Per Minute (KPM)
        total_minutes = (total_time_ms / 1000.0) / 60.0
        kpm = (total_chars / total_minutes) if total_minutes > 0 else 0.0

        # Human typing speed rarely exceeds 600 KPM (approx 120 WPM). BadUSB implants exceed 2,000 - 6,000 KPM.
        superhuman = kpm > 800.0 or (total_chars > 20 and total_time_ms < 1500)
        if superhuman:
            risks.append(f"Superhuman keystroke injection speed: ~{int(kpm)} KPM (Human baseline <= 600 KPM)")

        return ScriptAnalysisResult(
            total_instructions=len(instructions),
            string_characters_count=total_chars,
            total_estimated_time_ms=total_time_ms,
            burst_speed_kpm=round(kpm, 1),
            is_superhuman_speed=superhuman,
            commands_used=sorted(commands_seen),
            potential_risk_indicators=risks,
        )


def generate_benign_poc_script(marker_path: str = r"%TEMP%\portwatch_proof.txt") -> str:
    """Generate an authorized, non-destructive benign proof-of-concept DuckyScript for endpoint control audit."""
    return f"""REM --- PortWatch Benign Audit Proof-of-Execution ---
REM Intended for pre-authorized defensive control validation only
DELAY 1000
GUI r
DELAY 300
STRING cmd /c echo [PortWatch_Audit_Marker] Execution confirmed > "{marker_path}"
DELAY 100
ENTER
"""


def generate_tinyusb_descriptor_header(
    profile: MicrocontrollerProfile,
    custom_vid: Optional[str] = None,
    custom_pid: Optional[str] = None,
    manufacturer_str: str = "Authorized Audit Hardware",
    product_str: str = "Physical Audit Dongle",
) -> str:
    """Generate a C/C++ header configuration for TinyUSB / ESP-IDF microcontroller testing."""
    vid = custom_vid or profile.default_vid
    pid = custom_pid or profile.default_pid

    return f"""/*
 * Auto-generated by PortWatch Hardware Emulation Module
 * Target Board: {profile.board_name} ({profile.platform.value})
 * Mode: {profile.usb_mode}
 * Notes: {profile.notes}
 */

#ifndef PORTWATCH_TINYUSB_CONFIG_H
#define PORTWATCH_TINYUSB_CONFIG_H

#define USB_VID           0x{vid}
#define USB_PID           0x{pid}
#define USB_MANUFACTURER  "{manufacturer_str}"
#define USB_PRODUCT       "{product_str}"
#define USB_SERIAL_NUM    "PW-2026-AUDIT"

#define CFG_TUD_HID       1
#define CFG_TUD_CDC       1
#define CFG_TUD_MSC       {1 if profile.has_sd_storage else 0}

#endif // PORTWATCH_TINYUSB_CONFIG_H
"""
