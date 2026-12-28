"""Strict Pydantic schemas and input validators for PortWatch.

Enforces strict input validation on all configurations, external rules,
operator inputs, and hardware assessment models.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import (
    ConfidenceLevel,
    ControlStatus,
    DeviceStatus,
    FindingType,
    RiskLevel,
    ValidationStatus,
)

HEX_4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
VID_PID_RE = re.compile(r"^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$")


class PortWatchBaseModel(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        extra="forbid",
        arbitrary_types_allowed=True,
    )


class USBDeviceInputSchema(PortWatchBaseModel):
    """Strict schema for USB & HID hardware definitions."""

    device_id: str = Field(..., min_length=3, max_length=512, description="Windows PNP device instance ID")
    vendor_id: Optional[str] = Field(default=None, description="4-character hex vendor ID")
    product_id: Optional[str] = Field(default=None, description="4-character hex product ID")
    friendly_name: Optional[str] = Field(default=None, max_length=255)
    manufacturer: Optional[str] = Field(default=None, max_length=255)
    serial_number: Optional[str] = Field(default=None, max_length=255)
    device_class: Optional[str] = Field(default="USB", max_length=64)
    is_hid: bool = Field(default=False)
    status: str = Field(default=DeviceStatus.UNKNOWN.value)
    has_stable_serial: bool = Field(default=False)
    driver_service: Optional[str] = Field(default=None, max_length=128)
    allowlist_match: Optional[bool] = Field(default=None)

    @field_validator("vendor_id", "product_id")
    @classmethod
    def validate_hex_id(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v != "":
            cleaned = v.strip().upper()
            if not HEX_4_RE.match(cleaned):
                raise ValueError(f"Invalid 4-character hex ID: '{v}'. Expected format like '046D' or 'C52B'.")
            return cleaned
        return None


class FindingInputSchema(PortWatchBaseModel):
    """Strict validation for security findings."""

    finding_id: Optional[str] = Field(default=None, max_length=32)
    module: str = Field(..., min_length=2, max_length=128)
    title: str = Field(..., min_length=3, max_length=255)
    description: str = Field(default="")
    risk_level: RiskLevel = Field(...)
    confidence: ConfidenceLevel = Field(...)
    finding_type: FindingType = Field(default=FindingType.CONFIGURATION)
    validation_status: ValidationStatus = Field(default=ValidationStatus.UNVALIDATED)
    evidence: list[str] = Field(default_factory=list)
    recommendation: str = Field(default="")
    mitre_techniques: list[str] = Field(default_factory=list)
    affected_object: Optional[str] = Field(default=None, max_length=512)
    assessment_criteria: str = Field(default="")
    data_source: str = Field(default="")
    potential_impact: str = Field(default="")

    @field_validator("mitre_techniques")
    @classmethod
    def validate_mitre_id(cls, v: list[str]) -> list[str]:
        mitre_re = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)
        for t in v:
            if not mitre_re.match(t.strip()):
                raise ValueError(f"Invalid MITRE ATT&CK technique format: '{t}'. Expected e.g. 'T1200' or 'T1052.001'.")
        return [t.upper() for t in v]


class ControlCheckInputSchema(PortWatchBaseModel):
    """Validation for security control check definitions."""

    control_name: str = Field(..., min_length=2, max_length=255)
    category: str = Field(..., min_length=2, max_length=64)
    expected_state: str = Field(...)
    observed_state: str = Field(default="")
    compliant: Optional[bool] = Field(default=None)
    status: ControlStatus = Field(default=ControlStatus.UNKNOWN)
    risk_level: RiskLevel = Field(default=RiskLevel.INFO)
    evidence: str = Field(default="")
    remediation: str = Field(default="")
    data_source: str = Field(default="")


class RuleSetInputSchema(PortWatchBaseModel):
    """Strict input schema for external rules JSON configuration."""

    usb_allowlist: list[str] = Field(
        default_factory=list,
        description="List of allowed VID:PID pairs or Device IDs",
    )
    hid_known_programmable_hardware: dict[str, str] = Field(
        default_factory=dict,
        description="Mapping of VID:PID to hardware description (e.g. BadUSB/Teensy)",
    )
    security_baseline: dict[str, Any] = Field(
        default_factory=dict,
        description="Expected baseline overrides for security control checks",
    )

    @field_validator("usb_allowlist")
    @classmethod
    def validate_allowlist_entries(cls, v: list[str]) -> list[str]:
        validated = []
        for entry in v:
            cleaned = entry.strip()
            # Must be either VID:PID or a device instance id containing backslashes
            if "\\" in cleaned:
                validated.append(cleaned.upper())
            elif VID_PID_RE.match(cleaned):
                validated.append(cleaned.upper())
            else:
                raise ValueError(
                    f"Invalid allowlist entry: '{entry}'. Must be in 'VID:PID' format (e.g. '046D:C52B') "
                    "or a full Device Instance ID."
                )
        return validated

    @field_validator("hid_known_programmable_hardware")
    @classmethod
    def validate_hardware_keys(cls, v: dict[str, str]) -> dict[str, str]:
        validated = {}
        for key, desc in v.items():
            cleaned_key = key.strip().upper()
            if not VID_PID_RE.match(cleaned_key):
                raise ValueError(f"Invalid hardware key '{key}'. Must be in 'VID:PID' format (e.g. '16C0:0486').")
            validated[cleaned_key] = desc.strip()
        return validated


class EngagementConfigSchema(PortWatchBaseModel):
    """Validation for assessment session initialization parameters."""

    engagement_name: str = Field(default="Local Assessment", min_length=1, max_length=128)
    operator: str = Field(default="Analyst", min_length=1, max_length=128)
    authorization_reference: str = Field(default="", max_length=128)
    use_mock: bool = Field(default=False)
