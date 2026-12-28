"""USB Descriptor Fuzzing & Driver Robustness Utility.

Purpose:
--------
Evaluates the robustness and defensive boundary handling of local USB software
stacks, parsers, and driver abstractions when exposed to non-standard, truncated,
or adversarial USB descriptor packets.

Safety design:
--------------
- Non-destructive and controlled: Tests parsing boundaries, string decoders,
  and registry ingestion logic safely without causing operating system instability.
- Produces a structured DriverRobustnessScorecard detailing resilience against
  oversized strings, null-byte injections, boundary integer overflows, and
  malformed descriptor hierarchies.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional


class FuzzCategory(str, Enum):
    OVERSIZED_STRINGS = "oversized_strings"
    MALFORMED_LENGTHS = "malformed_lengths"
    NULL_BYTE_INJECTION = "null_byte_injection"
    OUT_OF_BOUNDS_ENDPOINTS = "out_of_bounds_endpoints"
    TRUNCATED_DESCRIPTORS = "truncated_descriptors"


@dataclass
class FuzzVector:
    name: str
    category: FuzzCategory
    raw_bytes: bytes
    description: str
    expected_safe_handling: str


@dataclass
class VectorTestResult:
    vector_name: str
    category: FuzzCategory
    passed_safely: bool
    exception_raised: Optional[str] = None
    sanitized_output_preview: str = ""


@dataclass
class RobustnessScorecard:
    total_vectors: int
    handled_safely: int
    unhandled_failures: int
    resilience_percentage: float
    rating: str  # "Highly Resilient", "Acceptable", "Vulnerable"
    results: list[VectorTestResult] = field(default_factory=list)


class USBCorpusGenerator:
    """Generates controlled synthetic descriptor mutations for robustness testing."""

    @classmethod
    def oversized_string_descriptor(cls, length: int = 1024) -> bytes:
        """String descriptor exceeding standard USB 255-byte limit."""
        # Standard USB String Descriptor header: [bLength, bDescriptorType (0x03), UTF-16LE characters]
        payload = "A" * (length // 2)
        encoded = payload.encode("utf-16le")
        total_len = min(len(encoded) + 2, 255)
        return bytes([total_len, 0x03]) + encoded

    @classmethod
    def null_byte_injection_descriptor(cls) -> bytes:
        """Injects null bytes and escape characters into vendor strings."""
        payload = "Logitech\x00Admin\x00\r\n\x1b[31mSpoofed\x00"
        encoded = payload.encode("utf-16le")
        return bytes([len(encoded) + 2, 0x03]) + encoded

    @classmethod
    def malformed_config_descriptor(cls) -> bytes:
        """Configuration descriptor claiming a wTotalLength larger than actual buffer."""
        # Standard header: bLength=9, bDescriptorType=2, wTotalLength=0xFFFF (65535 bytes claimed, 9 actual)
        return struct.pack("<BBHBBBBB", 9, 2, 0xFFFF, 1, 1, 0, 0xC0, 50)

    @classmethod
    def truncated_device_descriptor(cls) -> bytes:
        """Device descriptor truncated before VID/PID fields."""
        # Standard Device Descriptor is 18 bytes; truncate to 6 bytes
        return bytes([18, 0x01, 0x00, 0x02, 0x00, 0x00])

    @classmethod
    def invalid_endpoint_attributes(cls) -> bytes:
        """Endpoint descriptor with invalid bmAttributes and wMaxPacketSize zero."""
        # [bLength=7, bDescriptorType=5, bEndpointAddress=0x81, bmAttributes=0xFF, wMaxPacketSize=0, bInterval=0]
        return struct.pack("<BBBBHB", 7, 5, 0x81, 0xFF, 0, 0)

    @classmethod
    def build_standard_suite(cls) -> list[FuzzVector]:
        return [
            FuzzVector(
                name="Oversized String Descriptor (1024 bytes)",
                category=FuzzCategory.OVERSIZED_STRINGS,
                raw_bytes=cls.oversized_string_descriptor(1024),
                description="Tests buffer boundary handling for string descriptors larger than standard USB 255 bytes.",
                expected_safe_handling="Parser safely clamps or truncates without buffer overflow.",
            ),
            FuzzVector(
                name="Null-Byte & Terminal Escape Sequence Injection",
                category=FuzzCategory.NULL_BYTE_INJECTION,
                raw_bytes=cls.null_byte_injection_descriptor(),
                description="Tests whether embedded null bytes cause premature string truncation or terminal injection.",
                expected_safe_handling="Parser sanitizes non-printable and null characters cleanly.",
            ),
            FuzzVector(
                name="Mismatched wTotalLength Configuration Descriptor",
                category=FuzzCategory.MALFORMED_LENGTHS,
                raw_bytes=cls.malformed_config_descriptor(),
                description="Advertises 65535 bytes in wTotalLength while supplying only 9 bytes.",
                expected_safe_handling="Parser detects EOF/length mismatch without out-of-bounds read.",
            ),
            FuzzVector(
                name="Truncated Device Descriptor (6 of 18 bytes)",
                category=FuzzCategory.TRUNCATED_DESCRIPTORS,
                raw_bytes=cls.truncated_device_descriptor(),
                description="Cuts descriptor short before VID/PID offset.",
                expected_safe_handling="Parser flags incomplete header and gracefully defaults missing fields.",
            ),
            FuzzVector(
                name="Invalid Endpoint Attributes (bmAttributes=0xFF, Size=0)",
                category=FuzzCategory.OUT_OF_BOUNDS_ENDPOINTS,
                raw_bytes=cls.invalid_endpoint_attributes(),
                description="Supplies out-of-spec endpoint transfer type and zero packet length.",
                expected_safe_handling="Parser rejects or flags out-of-spec endpoint descriptor.",
            ),
        ]


class DriverRobustnessEvaluator:
    """Executes descriptor fuzz vectors against internal and local parsers."""

    @classmethod
    def parse_mock_descriptor(cls, raw: bytes) -> str:
        """Internal reference parser with defensive sanitization."""
        if len(raw) < 2:
            raise ValueError("Descriptor too short (< 2 bytes).")
        b_length = raw[0]
        b_type = raw[1]

        if b_type == 0x03:  # String Descriptor
            payload = raw[2:b_length]
            decoded = payload.decode("utf-16le", errors="replace")
            # Defensive sanitization of control/null characters
            sanitized = "".join(ch if ch.isprintable() and ch != "\x00" else "_" for ch in decoded)
            return sanitized[:255]

        if b_type == 0x02:  # Config Descriptor
            if len(raw) < 4:
                raise ValueError("Config descriptor header truncated.")
            total_len = struct.unpack("<H", raw[2:4])[0]
            if total_len > len(raw):
                return f"Parsed header safely. Warning: Claimed length {total_len} > actual {len(raw)}."
            return f"Config descriptor parsed OK (len={total_len})."

        if b_type == 0x01:  # Device Descriptor
            if len(raw) < 18:
                return f"Incomplete device descriptor ({len(raw)}/18 bytes). Handled with fallback."
            return "Device descriptor parsed OK."

        if b_type == 0x05:  # Endpoint
            if len(raw) < 7:
                raise ValueError("Endpoint descriptor truncated.")
            return "Endpoint descriptor parsed."

        return f"Unknown descriptor type 0x{b_type:02X} handled."

    @classmethod
    def evaluate(
        cls,
        suite: Optional[list[FuzzVector]] = None,
        custom_parser: Optional[Callable[[bytes], Any]] = None,
    ) -> RobustnessScorecard:
        vectors = suite or USBCorpusGenerator.build_standard_suite()
        parser_fn = custom_parser or cls.parse_mock_descriptor
        results: list[VectorTestResult] = []
        handled_safely = 0

        for vec in vectors:
            try:
                out = parser_fn(vec.raw_bytes)
                results.append(
                    VectorTestResult(
                        vector_name=vec.name,
                        category=vec.category,
                        passed_safely=True,
                        exception_raised=None,
                        sanitized_output_preview=str(out)[:80],
                    )
                )
                handled_safely += 1
            except Exception as exc:
                results.append(
                    VectorTestResult(
                        vector_name=vec.name,
                        category=vec.category,
                        passed_safely=False,
                        exception_raised=str(exc),
                        sanitized_output_preview="Unhandled Exception",
                    )
                )

        total = len(vectors)
        percentage = round((handled_safely / total) * 100.0, 1) if total > 0 else 0.0

        if percentage >= 90.0:
            rating = "Highly Resilient"
        elif percentage >= 70.0:
            rating = "Acceptable"
        else:
            rating = "Vulnerable"

        return RobustnessScorecard(
            total_vectors=total,
            handled_safely=handled_safely,
            unhandled_failures=total - handled_safely,
            resilience_percentage=percentage,
            rating=rating,
            results=results,
        )
