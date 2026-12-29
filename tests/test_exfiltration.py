"""Tests for USB Data Exfiltration & Suspicious Activity Analysis."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from portwatch.agent import AgentConfig, PortWatchFleetAgent
from portwatch.exfiltration_analysis import _scan_recent_files, analyze_suspicious_exfiltration
from portwatch.models import ControlCheckResult, ControlStatus, RiskLevel, USBDevice
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


def test_exfiltration_flags_unallowlisted_usbstor_when_write_block_disabled(monkeypatch):
    monkeypatch.setattr("portwatch.exfiltration_analysis._query_removable_volumes", lambda use_mock=False: [])
    dev = USBDevice(
        device_id="USBSTOR\\DISK&VEN_KINGSTON\\001",
        vendor_id="0951",
        product_id="1666",
        friendly_name="Kingston DataTraveler",
        manufacturer="Kingston",
        serial_number="001",
        driver_service="USBSTOR",
        status="OK",
        allowlist_match=False,
    )
    ctrl = ControlCheckResult(
        control_name="Removable Storage Write-Block",
        category="USB Policy",
        expected_state="Deny_Write == 1",
        observed_state="Not Configured",
        compliant=False,
        risk_level=RiskLevel.HIGH,
        status=ControlStatus.FAIL,
    )
    findings = analyze_suspicious_exfiltration([dev], [ctrl], use_mock=False)
    assert len(findings) == 1
    assert findings[0].risk_level == RiskLevel.HIGH
    assert "T1052.001" in findings[0].mitre_techniques[0]
    assert "Get-PnpDevice" in findings[0].verify_command


def test_exfiltration_skips_allowlisted_storage_low_false_positive(monkeypatch):
    monkeypatch.setattr("portwatch.exfiltration_analysis._query_removable_volumes", lambda use_mock=False: [])
    dev = USBDevice(
        device_id="USBSTOR\\DISK&VEN_CORP\\999",
        vendor_id="0951",
        product_id="1666",
        friendly_name="Corporate Encrypted Drive",
        manufacturer="Kingston",
        serial_number="999",
        driver_service="USBSTOR",
        status="OK",
        allowlist_match=True,
    )
    findings = analyze_suspicious_exfiltration([dev], use_mock=False)
    assert findings == []


def test_exfiltration_flags_covert_rndis_channel(monkeypatch):
    monkeypatch.setattr("portwatch.exfiltration_analysis._query_removable_volumes", lambda use_mock=False: [])
    dev = USBDevice(
        device_id="USB\\VID_1234&PID_5678\\RNDIS1",
        vendor_id="1234",
        product_id="5678",
        friendly_name="Unknown USB RNDIS Gadget",
        manufacturer="Generic",
        serial_number="RNDIS1",
        driver_service="rndismp",
        status="OK",
        allowlist_match=None,
    )
    findings = analyze_suspicious_exfiltration([dev], use_mock=False)
    assert len(findings) == 1
    assert findings[0].risk_level == RiskLevel.HIGH
    assert "RNDIS" in findings[0].description


def test_scan_recent_files_detects_sensitive_archives(tmp_path: Path):
    archive = tmp_path / "dump_pelanggan.zip"
    archive.write_bytes(b"PK\x03\x04dummy")
    note = tmp_path / "readme.txt"
    note.write_text("hello", encoding="utf-8")

    recent, sensitive = _scan_recent_files(tmp_path, recent_minutes=60)
    assert len(recent) == 2
    assert len(sensitive) == 1
    assert sensitive[0].endswith("dump_pelanggan.zip")


def test_api_assessment_exfiltration_endpoint():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    res = client.post("/api/assessment/exfiltration")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["findings_count"] >= 1


def test_agent_emits_exfiltration_alert_on_usbstor_arrival(monkeypatch):
    cfg = AgentConfig(controller_url="http://127.0.0.1:8000", agent_id="AGT-EXFIL", ip_address="192.168.1.55")
    agent = PortWatchFleetAgent(cfg)
    events: list[dict] = []

    def fake_post(url, data):
        events.append(data)
        return {"status": "success"}

    monkeypatch.setattr(agent, "_post_json", fake_post)
    dev = USBDevice(
        device_id="USBSTOR\\DISK&VEN_SANDISK\\123",
        vendor_id="0781",
        product_id="5583",
        friendly_name="SanDisk Ultra",
        manufacturer="SanDisk",
        serial_number="123",
        driver_service="USBSTOR",
        status="OK",
        allowlist_match=False,
    )
    agent._handle_device_arrived(dev)
    assert any(e.get("event_type") == "usb_exfiltration_alert" for e in events)


def test_exfiltration_skips_disconnected_historical_usbstor(monkeypatch):
    monkeypatch.setattr("portwatch.exfiltration_analysis._query_removable_volumes", lambda use_mock=False: [])
    dev = USBDevice(
        device_id="USBSTOR\\DISK&VEN_OLD\\000",
        vendor_id="0781",
        product_id="5583",
        friendly_name="Old Flash Drive",
        manufacturer="SanDisk",
        serial_number="000",
        driver_service="USBSTOR",
        status="Unknown",
        allowlist_match=False,
    )
    findings = analyze_suspicious_exfiltration([dev], use_mock=False)
    assert findings == []


def test_exfiltration_skips_storage_when_write_block_pass(monkeypatch):
    monkeypatch.setattr("portwatch.exfiltration_analysis._query_removable_volumes", lambda use_mock=False: [])
    dev = USBDevice(
        device_id="USBSTOR\\DISK&VEN_KINGSTON\\001",
        vendor_id="0951",
        product_id="1666",
        friendly_name="Kingston DataTraveler",
        manufacturer="Kingston",
        serial_number="001",
        driver_service="USBSTOR",
        status="OK",
        allowlist_match=False,
    )
    ctrl = ControlCheckResult(
        control_name="Removable Storage Write-Block",
        category="USB Policy",
        expected_state="Deny_Write == 1",
        observed_state="Deny_Write == 1",
        compliant=True,
        risk_level=RiskLevel.INFO,
        status=ControlStatus.PASS,
    )
    findings = analyze_suspicious_exfiltration([dev], [ctrl], use_mock=False)
    assert findings == []


def test_scan_recent_files_ignores_os_metadata_and_temp_files(tmp_path: Path):
    (tmp_path / "desktop.ini").write_text("[.ShellClassInfo]", encoding="utf-8")
    (tmp_path / "Thumbs.db").write_bytes(b"thumb")
    (tmp_path / "~$report.docx").write_bytes(b"lock")
    (tmp_path / "scratch.tmp").write_text("tmp", encoding="utf-8")

    recent, sensitive = _scan_recent_files(tmp_path, recent_minutes=60)
    assert recent == []
    assert sensitive == []


def test_service_deduplicates_repeated_hid_and_exfiltration_scans():
    svc = PortWatchService(use_mock=True)
    svc.run_usb_recon()
    first_hid = svc.run_hid_assessment()
    second_hid = svc.run_hid_assessment()
    assert len(first_hid) >= 1
    assert second_hid == []

    first_exfil = svc.run_exfiltration_analysis()
    second_exfil = svc.run_exfiltration_analysis()
    assert len(first_exfil) >= 1
    assert second_exfil == []

