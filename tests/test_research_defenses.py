"""Tests for Research-Backed USB/HID Defenses (GoodUSB, Keystroke CV, HID-Shell)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from portwatch.models import RiskLevel, USBDevice
from portwatch.research_defenses import (
    analyze_keystroke_dynamics,
    correlate_hid_shell_window,
    evaluate_goodusb_expectation,
)
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


def test_goodusb_expectation_flags_storage_exposing_hid_keyboard():
    bad_flash = USBDevice(
        device_id="USB\\VID_0781&PID_5583\\BAD1",
        vendor_id="0781",
        product_id="5583",
        friendly_name="SanDisk Flash Drive",
        manufacturer="SanDisk",
        serial_number="BAD1",
        driver_service="kbdhid",
        is_hid=True,
        status="OK",
        allowlist_match=False,
    )
    findings = evaluate_goodusb_expectation([bad_flash])
    assert len(findings) == 1
    assert findings[0].risk_level == RiskLevel.HIGH
    assert "10.1145/2818000.2818040" in findings[0].assessment_criteria


def test_keystroke_dynamics_catches_paced_injection_vs_human():
    # Throttled/paced BadUSB (~120ms per key, near-zero variance)
    robotic = [120.0, 121.0, 119.0, 120.0, 122.0, 118.0, 120.0, 121.0, 119.0, 120.0, 121.0, 120.0]
    res_bot = analyze_keystroke_dynamics(robotic)
    assert res_bot["is_robotic_paced"] is True
    assert res_bot["cv"] < 0.15

    # Natural human free-text typing (higher rhythm variance)
    human = [85.0, 210.0, 130.0, 340.0, 95.0, 160.0, 280.0, 110.0, 195.0, 75.0, 260.0, 145.0]
    res_hum = analyze_keystroke_dynamics(human)
    assert res_hum["is_robotic_paced"] is False
    assert res_hum["cv"] >= 0.15


def test_hid_to_shell_temporal_correlation():
    hid = USBDevice(
        device_id="USB\\VID_2341&PID_8036\\DUCKY1",
        vendor_id="2341",
        product_id="8036",
        friendly_name="Arduino Leonardo",
        manufacturer="Arduino",
        serial_number="DUCKY1",
        is_hid=True,
        last_connected="2026-12-28T04:00:00",
        status="OK",
        allowlist_match=False,
    )
    proc_events = [
        {"process_name": "powershell.exe", "timestamp": "2026-12-28T04:00:04", "command_line": "powershell -w hidden"},
    ]
    findings = correlate_hid_shell_window([hid], proc_events, window_seconds=15)
    assert len(findings) == 1
    assert findings[0].risk_level == RiskLevel.CRITICAL
    assert "10.48550/arXiv.2302.04541" in findings[0].assessment_criteria


def test_api_keystroke_dynamics_endpoint():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    res = client.post("/api/assessment/keystroke-dynamics", json=[100.0] * 14)
    assert res.status_code == 200
    assert res.json()["is_robotic_paced"] is True
