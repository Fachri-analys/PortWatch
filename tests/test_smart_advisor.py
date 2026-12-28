"""Tests for Incident Storyline, Containment Playbook & Zero-Touch Allowlist Advisor."""
from __future__ import annotations

from fastapi.testclient import TestClient

from portwatch.models import (
    AssessmentSession,
    ConfidenceLevel,
    ControlCheckResult,
    ControlStatus,
    Finding,
    RiskLevel,
    USBDevice,
)
from portwatch.service import PortWatchService
from portwatch.smart_advisor import build_incident_storyline_and_playbook, suggest_safe_allowlist
from portwatch.web.app import create_app


def test_storyline_and_playbook_generates_reversible_commands():
    session = AssessmentSession()
    session.findings.append(
        Finding(
            module="exfiltration_analysis",
            title="Potensi Eksfiltrasi Data via USBSTOR",
            description="Storage aktif di luar allowlist",
            risk_level=RiskLevel.HIGH,
            confidence=ConfidenceLevel.CONFIRMED,
            affected_object="USBSTOR\\DISK&VEN_KINGSTON\\001",
        )
    )
    session.findings.append(
        Finding(
            module="exfiltration_analysis",
            title="Aktivitas Penulisan File Baru di E:",
            description="File zip baru",
            risk_level=RiskLevel.CRITICAL,
            confidence=ConfidenceLevel.CONFIRMED,
            affected_object="E: (USB_TRANSFER)",
        )
    )
    session.control_checks.append(
        ControlCheckResult(
            control_name="Removable Storage Write-Block",
            category="USB Policy",
            expected_state="Deny_Write == 1",
            observed_state="Not Configured",
            compliant=False,
            risk_level=RiskLevel.HIGH,
            status=ControlStatus.FAIL,
        )
    )

    pack = build_incident_storyline_and_playbook(session)
    assert pack["blast_radius_score"] >= 60
    assert pack["posture"] in ("ELEVATED", "CRITICAL")
    assert len(pack["storyline"]) == 1
    pb = pack["playbook"]
    assert any("Disable-PnpDevice" in c for c in pb["device_isolation"])
    assert any("Enable-PnpDevice" in c for c in pb["rollback_commands"])
    assert any("Get-FileHash" in c for c in pb["forensic_preservation"])
    assert any("Deny_Write" in c for c in pb["policy_hardening"])


def test_allowlist_advisor_excludes_storage_and_risky_devices():
    safe_mouse = USBDevice(
        device_id="USB\\VID_046D&PID_C52B\\SERIAL01",
        vendor_id="046D",
        product_id="C52B",
        friendly_name="Logitech Unifying Receiver",
        manufacturer="Logitech",
        serial_number="SERIAL01",
        has_stable_serial=True,
        driver_service="HidUsb",
        is_hid=True,
        status="OK",
    )
    usbstor = USBDevice(
        device_id="USBSTOR\\DISK&VEN_KINGSTON\\999",
        vendor_id="0951",
        product_id="1666",
        friendly_name="Kingston DataTraveler",
        manufacturer="Kingston",
        serial_number="999",
        has_stable_serial=True,
        driver_service="USBSTOR",
        status="OK",
    )
    draft = suggest_safe_allowlist([safe_mouse, usbstor], [], expiry_days=90)
    assert draft["recommended_count"] == 1
    assert draft["excluded_count"] == 1
    assert draft["rules_snippet"]["usb_allowlist"][0]["match"] == "046D:C52B"
    assert draft["excluded_devices"][0]["vid_pid"] == "0951:1666"


def test_api_storyline_and_allowlist_advisor_endpoints():
    svc = PortWatchService(use_mock=True)
    svc.run_usb_recon()
    svc.run_exfiltration_analysis()
    app = create_app(service=svc)
    client = TestClient(app)

    res_story = client.get("/api/assessment/storyline")
    assert res_story.status_code == 200
    assert "blast_radius_score" in res_story.json()

    res_adv = client.get("/api/assessment/allowlist-advisor")
    assert res_adv.status_code == 200
    assert "rules_snippet" in res_adv.json()

    res_findings = client.get("/findings")
    assert res_findings.status_code == 200
    assert "Incident Storyline" in res_findings.text

    res_devices = client.get("/devices")
    assert res_devices.status_code == 200
    assert "Smart Allowlist Advisor" in res_devices.text
