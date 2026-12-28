"""Comprehensive unit tests for Phase 1: Database Storage, Pydantic Validation, and Plugins."""
from pathlib import Path

import pytest
from pydantic import ValidationError

from portwatch.db.database import SessionLocal, init_db
from portwatch.db.repository import SessionRepository
from portwatch.models import (
    AssessmentSession,
    ConfidenceLevel,
    ControlCheckResult,
    ControlStatus,
    DeviceStatus,
    EventRecord,
    Finding,
    FindingType,
    RiskLevel,
    USBDevice,
    ValidationStatus,
)
from portwatch.plugins.base import BaseAssessmentPlugin
from portwatch.plugins.registry import PluginRegistry
from portwatch.schemas import (
    ControlCheckInputSchema,
    EngagementConfigSchema,
    FindingInputSchema,
    RuleSetInputSchema,
    USBDeviceInputSchema,
)


# =============================================================================
# 1. Database & Repository Tests (SQLAlchemy)
# =============================================================================

def test_database_persistence_and_retrieval(tmp_path):
    init_db()
    repo = SessionRepository()

    # Create dummy session
    session = AssessmentSession(
        engagement_name="Red Team Audit Alpha",
        operator="Lead Architect",
        authorization_reference="ROE-2026-001",
    )
    # Add USB Device
    session.devices.append(
        USBDevice(
            device_id="USB\\VID_046D&PID_C52B\\5&326C0CA&0&1",
            vendor_id="046D",
            product_id="C52B",
            friendly_name="Logitech Unifying Receiver",
            manufacturer="Logitech",
            serial_number="5&326C0CA&0&1",
            status=DeviceStatus.PRESENT.value,
            driver_service="HidUsb",
            registry_path=r"HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_046D&PID_C52B\5&326C0CA&0&1",
            verify_command='reg query "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB\\VID_046D&PID_C52B\\5&326C0CA&0&1"',
            allowlist_match=True,
        )
    )
    # Add Finding
    session.findings.append(
        Finding(
            module="hid_assessment",
            title="Programmable Keystroke Injector Detected",
            description="Hardware matches known Rubber Ducky profile.",
            risk_level=RiskLevel.HIGH,
            confidence=ConfidenceLevel.CONFIRMED,
            finding_type=FindingType.INDICATOR,
            validation_status=ValidationStatus.CONFIRMED_ONSITE,
            mitre_techniques=["T1200"],
            evidence=["VID:PID 16C0:0486 matched known Teensy/Ducky list."],
            verify_command='Get-PnpDevice -InstanceId "USB\\VID_16C0&PID_0486*"',
        )
    )
    # Add Control Check
    session.control_checks.append(
        ControlCheckResult(
            control_name="USB Storage Policy",
            category="Removable Storage",
            expected_state="Start = 4 (Disabled)",
            observed_state="Start = 3 (Enabled)",
            compliant=False,
            risk_level=RiskLevel.MEDIUM,
            status=ControlStatus.FAIL,
            data_source=r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR",
            verify_command=r'reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start',
            explanation="Mencegah akses USB mass storage yang tidak terotorisasi.",
        )
    )
    # Add Event Record
    session.events.append(
        EventRecord(
            event_id=410,
            log_name="Microsoft-Windows-Kernel-PnP/Configuration",
            source="Microsoft-Windows-Kernel-PnP",
            level="Information",
            time_created="2026-11-30T00:10:00Z",
            message="DeviceInstanceId=USB\\VID_046D&PID_C52B\\5&326C0CA&0&1",
            computer="TEST-HOST",
        )
    )

    # Save to database
    db_id = repo.save(session, output_dir=str(tmp_path))
    assert db_id > 0

    # Retrieve from database
    loaded = repo.get_by_id(db_id)
    assert loaded is not None
    assert loaded.engagement_name == "Red Team Audit Alpha"
    assert loaded.operator == "Lead Architect"
    assert len(loaded.devices) == 1
    assert loaded.devices[0].vendor_id == "046D"
    assert loaded.devices[0].driver_service == "HidUsb"
    assert "reg query" in loaded.devices[0].verify_command
    assert len(loaded.findings) == 1
    assert loaded.findings[0].risk_level == RiskLevel.HIGH
    assert loaded.findings[0].mitre_techniques == ["T1200"]
    assert "Get-PnpDevice" in loaded.findings[0].verify_command
    assert len(loaded.control_checks) == 1
    assert loaded.control_checks[0].compliant is False
    assert loaded.control_checks[0].explanation.startswith("Mencegah")
    assert "USBSTOR" in loaded.control_checks[0].verify_command
    assert len(loaded.events) == 1
    assert loaded.events[0].event_id == 410
    assert loaded.events[0].log_name == "Microsoft-Windows-Kernel-PnP/Configuration"

    # List all
    all_sessions = repo.list_all()
    assert any(s["id"] == db_id for s in all_sessions)


# =============================================================================
# 2. Strict Input Validation (Pydantic V2)
# =============================================================================

def test_pydantic_usb_device_validation():
    # Valid device
    valid = USBDeviceInputSchema(
        device_id="USB\\VID_046D&PID_C52B\\12345",
        vendor_id="046d",
        product_id="c52b",
    )
    assert valid.vendor_id == "046D"  # Normalized to uppercase

    # Invalid vendor ID (not 4-character hex)
    with pytest.raises(ValidationError):
        USBDeviceInputSchema(
            device_id="USB\\TEST",
            vendor_id="NONHEX!",
            product_id="C52B",
        )


def test_pydantic_finding_mitre_validation():
    # Valid finding with MITRE techniques
    f_valid = FindingInputSchema(
        module="hid_assessment",
        title="Unauthorized HID Keystroke Injector",
        risk_level=RiskLevel.HIGH,
        confidence=ConfidenceLevel.CONFIRMED,
        mitre_techniques=["T1200", "t1052.001"],
    )
    assert f_valid.mitre_techniques == ["T1200", "T1052.001"]

    # Invalid MITRE technique format
    with pytest.raises(ValidationError):
        FindingInputSchema(
            module="hid_assessment",
            title="Bad technique format",
            risk_level=RiskLevel.LOW,
            confidence=ConfidenceLevel.POSSIBLE,
            mitre_techniques=["INVALID_MITRE_TAG"],
        )


def test_pydantic_ruleset_validation():
    valid_rules = RuleSetInputSchema(
        usb_allowlist=["046D:C52B", "USB\\VID_1234&PID_5678\\ABC"],
        hid_known_programmable_hardware={"16C0:0486": "Teensyduino"},
    )
    assert len(valid_rules.usb_allowlist) == 2
    assert "16C0:0486" in valid_rules.hid_known_programmable_hardware

    # Malformed VID:PID in allowlist
    with pytest.raises(ValidationError):
        RuleSetInputSchema(usb_allowlist=["NOT_A_VID_PID"])


# =============================================================================
# 3. Modular Plugin Architecture Tests
# =============================================================================

def test_plugin_registration_and_execution():
    test_registry = PluginRegistry()

    class CustomNetworkAuditPlugin(BaseAssessmentPlugin):
        name = "custom_network_audit"
        version = "1.0.0"
        category = "network_recon"
        description = "Test plugin for custom network assessment"

        def is_applicable(self, session: AssessmentSession) -> bool:
            return True

        def execute(self, session: AssessmentSession, **kwargs) -> list[Finding]:
            finding = Finding(
                module=self.name,
                title="Unrestricted Physical Ethernet Interface",
                description="802.1X authentication not enforced on adapter.",
                risk_level=RiskLevel.MEDIUM,
                confidence=ConfidenceLevel.CONFIRMED,
            )
            session.findings.append(finding)
            return [finding]

    # Register plugin
    test_registry.register(CustomNetworkAuditPlugin)
    plugin = test_registry.get("custom_network_audit")
    assert plugin is not None
    assert plugin.name == "custom_network_audit"

    # Execute plugin
    session = AssessmentSession()
    res = test_registry.execute_plugin("custom_network_audit", session)
    assert len(res) == 1
    assert session.findings[0].title == "Unrestricted Physical Ethernet Interface"

    # Category execution
    cat_results = test_registry.execute_category("network_recon", session)
    assert "custom_network_audit" in cat_results
