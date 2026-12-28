"""YARA Inspection Engine for PortWatch Artifact & Firmware Analysis.

Provides rule compilation, byte-level and file scanning to detect BadUSB scripts,
DuckyScript payloads, stage-zero downloaders, and suspicious USB descriptor patterns.
Uses native yara-python if available, otherwise falls back seamlessly to a high-speed
built-in pattern matching engine.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .logging_setup import get_logger

log = get_logger()

try:
    import yara  # type: ignore

    _HAS_YARA_NATIVE = True
except ImportError:
    _HAS_YARA_NATIVE = False


@dataclass
class YaraMatchResult:
    rule_name: str
    description: str
    matched_strings: list[str] = field(default_factory=list)
    offsets: list[int] = field(default_factory=list)
    file_path: Optional[str] = None
    tags: list[str] = field(default_factory=list)


@dataclass
class BuiltinRule:
    name: str
    description: str
    patterns: list[bytes]
    regexes: list[re.Pattern] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


# Predefined detection rules for physical attack artifacts & BadUSB scripts
BUILTIN_RULES: list[BuiltinRule] = [
    BuiltinRule(
        name="BadUSB_DuckyScript_Execution",
        description="Detects typical DuckyScript keystroke injection payload structure.",
        patterns=[b"DELAY", b"STRING", b"ENTER", b"GUI r"],
        tags=["duckyscript", "badusb", "keystroke_injection"],
    ),
    BuiltinRule(
        name="BadUSB_Powershell_DownloadExecute",
        description="Detects hidden PowerShell download-and-execute one-liners in USB payloads.",
        patterns=[b"powershell", b"DownloadString", b"IEX"],
        regexes=[
            re.compile(rb"powershell.*(-w|-windowstyle)\s+hidden", re.IGNORECASE),
            re.compile(rb"Net\.WebClient.*Download(File|String)", re.IGNORECASE),
        ],
        tags=["powershell", "c2", "downloader"],
    ),
    BuiltinRule(
        name="Suspicious_USB_Descriptor_Config",
        description="Detects anomalous TinyUSB / BadUSB descriptor definitions in source or binary.",
        patterns=[b"CFG_TUD_HID", b"CFG_TUD_CDC", b"PW-2026-AUDIT"],
        tags=["tinyusb", "firmware", "implant"],
    ),
]


class YaraEngine:
    """Artifact inspection and pattern matching engine with YARA-compatible semantics."""

    def __init__(self, custom_yara_source: Optional[str] = None) -> None:
        self.compiled_yara: Any = None
        self.builtin_rules = list(BUILTIN_RULES)

        if _HAS_YARA_NATIVE and custom_yara_source:
            try:
                self.compiled_yara = yara.compile(source=custom_yara_source)
                log.info("YaraEngine: Successfully compiled native YARA rules.")
            except Exception as exc:
                log.warning("YaraEngine: Native compilation error: %s. Using fallback matcher.", exc)

    def scan_bytes(self, data: bytes, identifier: str = "memory_buffer") -> list[YaraMatchResult]:
        """Scan raw byte array against compiled rules and return matches."""
        results: list[YaraMatchResult] = []

        # 1. Native YARA scanning if available and compiled
        if self.compiled_yara is not None:
            try:
                native_matches = self.compiled_yara.match(data=data)
                for m in native_matches:
                    strings = [str(s[2]) for s in m.strings]
                    offsets = [s[0] for s in m.strings]
                    results.append(
                        YaraMatchResult(
                            rule_name=m.rule,
                            description=m.meta.get("description", ""),
                            matched_strings=strings,
                            offsets=offsets,
                            file_path=identifier,
                            tags=list(m.tags),
                        )
                    )
                return results
            except Exception as exc:
                log.warning("YaraEngine: Native match failed: %s. Falling back to built-in rules.", exc)

        # 2. Pure Python fallback pattern matcher
        for rule in self.builtin_rules:
            matched_strs: list[str] = []
            offsets: list[int] = []

            # Check literal patterns
            for pat in rule.patterns:
                idx = data.find(pat)
                if idx != -1:
                    matched_strs.append(pat.decode("utf-8", errors="replace"))
                    offsets.append(idx)

            # Check regex patterns if any
            for rx in rule.regexes:
                match = rx.search(data)
                if match:
                    matched_strs.append(match.group(0).decode("utf-8", errors="replace"))
                    offsets.append(match.start())

            # Rule hit if at least 2 patterns matched (or 1 if only 1 defined)
            threshold = 2 if len(rule.patterns) >= 2 else 1
            if len(matched_strs) >= threshold:
                results.append(
                    YaraMatchResult(
                        rule_name=rule.name,
                        description=rule.description,
                        matched_strings=matched_strs,
                        offsets=offsets,
                        file_path=identifier,
                        tags=rule.tags,
                    )
                )

        return results

    def scan_file(self, file_path: Path) -> list[YaraMatchResult]:
        """Read and scan a file from filesystem."""
        try:
            data = file_path.read_bytes()
            return self.scan_bytes(data, identifier=str(file_path))
        except Exception as exc:
            log.warning("YaraEngine: Could not read file %s: %s", file_path, exc)
            return []
