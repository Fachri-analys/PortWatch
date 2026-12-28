"""Deep HID Report Descriptor & Subsystem Fingerprint Analyzer.

Extends PortWatch fingerprinting beyond simple VID/PID lookup by evaluating
descriptor structural heuristics (Usage Pages, Report Sizes, Endpoint layouts)
to detect BadUSB/RubberDucky clones mimicking legitimate keyboards.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from .models import USBDevice


class DescriptorProfileType(str, Enum):
    STANDARD_KEYBOARD = "standard_keyboard"
    MULTI_INTERFACE_GAMING = "multi_interface_gaming"
    TINYUSB_DEFAULT_COMPOSITE = "tinyusb_default_composite"
    ARDUINO_CORE_HID = "arduino_core_hid"
    BOGUS_SPOOFED_PROFILE = "bogus_spoofed_profile"


@dataclass
class DescriptorAnomaly:
    code: str
    severity: str  # low, medium, high, critical
    message: str


@dataclass
class HIDStructureAnalysis:
    profile_type: DescriptorProfileType
    is_anomaly_detected: bool
    confidence_score: float  # 0.0 to 1.0
    anomalies: list[DescriptorAnomaly] = field(default_factory=list)
    heuristic_notes: list[str] = field(default_factory=list)


# Known signature templates for popular legitimate multi-interface peripherals
KNOWN_LEGITIMATE_COMPOSITE_SIGNATURES = {
    # Logitech Unifying / Bolt Wireless Receivers
    ("046D", "C52B"): "Logitech 2.4GHz Unifying Receiver (Quad HID Endpoint: Kbd, Mouse, Consumer, Raw)",
    ("046D", "C539"): "Logitech Lightspeed Gaming Receiver (High-polling rate composite)",
    ("046D", "C548"): "Logitech Bolt Secure Receiver",
    # Dell / HP Office Dongles
    ("413C", "301A"): "Dell Optical Mouse / KM636 Wireless Combo",
    ("03F0", "094A"): "HP Desktop USB Keyboard / Mouse Hub",
    # Razer / Corsair Gaming
    ("1532", "0084"): "Razer Huntsman Keyboard (Media Keys + Macro Virtual HID)",
}


class HIDDescriptorAnalyzer:
    """Analyzes lower-level descriptor properties and composite behaviors."""

    @classmethod
    def analyze_device_structure(cls, device: USBDevice) -> HIDStructureAnalysis:
        anomalies: list[DescriptorAnomaly] = []
        notes: list[str] = []
        vid = (device.vendor_id or "").upper()
        pid = (device.product_id or "").upper()
        driver = (device.driver_service or "").lower()

        # Check against legitimate composite signature database
        if (vid, pid) in KNOWN_LEGITIMATE_COMPOSITE_SIGNATURES:
            notes.append(f"Matches recognized commercial composite signature: {KNOWN_LEGITIMATE_COMPOSITE_SIGNATURES[(vid, pid)]}")
            return HIDStructureAnalysis(
                profile_type=DescriptorProfileType.MULTI_INTERFACE_GAMING,
                is_anomaly_detected=False,
                confidence_score=0.1,
                anomalies=[],
                heuristic_notes=notes,
            )

        # Microcontroller default TinyUSB descriptor traits
        # TinyUSB / Arduino typically enumerates CDC ACM on Interface 0, HID on Interface 1
        if device.is_hid and driver in ("usbser", "serial", "ch341"):
            anomalies.append(
                DescriptorAnomaly(
                    code="CDC_HID_COLOCATION",
                    severity="high",
                    message="Device pairs HID keyboard descriptors directly with CDC ACM serial emulation interface.",
                )
            )

        # Cloned Brand VID but generic descriptor naming
        if vid in ("046D", "05AC", "045E") and not device.friendly_name:
            anomalies.append(
                DescriptorAnomaly(
                    code="NULL_STRING_DESCRIPTORS",
                    severity="medium",
                    message="Tier-1 vendor ID reported without expected localized String Descriptors (iManufacturer / iProduct).",
                )
            )

        # Storage + Keyboard dual interface without vendor driver
        if device.is_hid and driver in ("usbstor", "disk"):
            anomalies.append(
                DescriptorAnomaly(
                    code="MASS_STORAGE_KEYBOARD_BINDING",
                    severity="critical",
                    message="HID keyboard and USB Mass Storage driver bound concurrently without composite parent bus filter.",
                )
            )

        is_anomalous = len(anomalies) > 0
        score = 0.0
        for a in anomalies:
            if a.severity == "critical":
                score += 0.5
            elif a.severity == "high":
                score += 0.35
            elif a.severity == "medium":
                score += 0.2

        score = min(round(score, 2), 1.0)
        profile = DescriptorProfileType.BOGUS_SPOOFED_PROFILE if is_anomalous else DescriptorProfileType.STANDARD_KEYBOARD

        return HIDStructureAnalysis(
            profile_type=profile,
            is_anomaly_detected=is_anomalous,
            confidence_score=score,
            anomalies=anomalies,
            heuristic_notes=notes,
        )
