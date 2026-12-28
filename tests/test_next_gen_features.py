"""Unit & Integration Tests for Next-Gen Capabilities.

Covers:
  - ActiveDefenseManager (Auto-quarantine guardrails, immunity & allowlist protection)
  - KeystrokeShield (KPM velocity calculation, robotic jitter detection)
  - SetupapiForensicParser (Log text parsing, INF extraction, install timestamps)
  - USBTopologyBuilder (Hierarchical tree generation)
  - Web API new endpoints (/topology, /quarantine, /keystroke/simulate)
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from portwatch.active_defense import (
    ActiveDefenseManager,
    QuarantineAction,
    QuarantineRecord,
)
from portwatch.keystroke_shield import KeystrokeMetrics, KeystrokeShield
from portwatch.models import RiskLevel, USBDevice
from portwatch.service import PortWatchService
from portwatch.setupapi_forensics import SetupapiDeviceEntry, SetupapiForensicParser
from portwatch.topology_visualizer import TopologyNode, USBTopologyBuilder
from portwatch.web.app import create_app


def _make_device(**overrides) -> USBDevice:
    defaults = {
        "device_id": "USB\\VID_303A&PID_1001\\TEST_ESP",
        "vendor_id": "303A",
        "product_id": "1001",
        "friendly_name": "USB Input Device",
        "manufacturer": "Espressif",
        "serial_number": "123456",
        "is_hid": True,
        "has_stable_serial": True,
        "driver_service": "usbser",
        "allowlist_match": None,
    }
    defaults.update(overrides)
    return USBDevice(**defaults)


# ============================================================================
# Active Defense & Quarantine Tests
# ============================================================================

def test_quarantine_allowlisted_device_skipped():
    mgr = ActiveDefenseManager(dry_run=True)
    dev = _make_device(allowlist_match=True)
    record = mgr.evaluate_and_enforce(dev, spoof_score=0.90)
    assert record.action == QuarantineAction.SKIPPED_ALLOWLIST
    assert "allowlist" in record.reason.lower()


def test_quarantine_immune_core_peripheral_skipped():
    mgr = ActiveDefenseManager(dry_run=True)
    dev = _make_device(
        device_id="USB\\ROOT_HUB30\\4&1a2b3c",
        friendly_name="USB Root Hub (USB 3.0)",
    )
    record = mgr.evaluate_and_enforce(dev, spoof_score=0.95)
    assert record.action == QuarantineAction.SKIPPED_IMMUNE


def test_quarantine_dry_run_simulation():
    mgr = ActiveDefenseManager(dry_run=True)
    dev = _make_device(friendly_name="Rogue ESP32-S3 Keyboard")
    record = mgr.evaluate_and_enforce(dev, spoof_score=0.85, reason="BadUSB detected")
    assert record.action == QuarantineAction.SIMULATED_DISABLE
    assert "[DRY-RUN]" in record.reason


def test_restore_quarantine_simulation():
    mgr = ActiveDefenseManager(dry_run=True)
    ok, err = mgr.restore_device("USB\\VID_303A&PID_1001\\TEST_ESP")
    assert ok is True
    assert err is None


# ============================================================================
# Keystroke Shield Rate Limiter Tests
# ============================================================================

def test_keystroke_shield_superhuman_detection():
    shield = KeystrokeShield(kpm_threshold=900.0)
    # Simulate high speed burst: 30 keys with 8ms interval -> ~7500 KPM
    metrics_list = shield.simulate_attack_stream(char_count=30, fixed_delay_ms=8.0)
    last = metrics_list[-1]
    assert last.is_superhuman is True
    assert last.is_injection_attack is True
    assert last.current_kpm > 2000.0
    assert last.timing_variance_ms < 2.0  # robotic low jitter


def test_keystroke_shield_human_typing_allowed():
    shield = KeystrokeShield(kpm_threshold=900.0)
    # Simulate normal human typing with high jitter: ~150ms per key -> ~400 KPM
    import random
    rng = random.Random(42)
    sim_time = 1000.0
    for _ in range(20):
        shield.register_keystroke(custom_time=sim_time)
        sim_time += rng.uniform(0.12, 0.25)
    metrics = shield.compute_metrics()
    assert metrics.is_superhuman is False
    assert metrics.is_injection_attack is False


# ============================================================================
# SetupAPI Forensics Log Parser Tests
# ============================================================================

SAMPLE_SETUPAPI_LOG = """
>>>  [Device Install (Hardware initiated) - USB\\VID_303A&PID_1001\\0001]
>>>  Section start 2026/04/10 11:20:15.500
      cmd: C:\\Windows\\system32\\deviceinstall.exe
     inf: Opened INF: 'C:\\Windows\\System32\\DriverStore\\FileRepository\\usb.inf\\usb.inf'
<<<  Section end 2026/04/10 11:20:16.100 [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\\VID_16C0&PID_0483\\TEST]
>>>  Section start 2026/04/10 12:00:00.000
<<<  Section end 2026/04/10 12:00:01.000 [Exit status: FAILURE]
"""

def test_setupapi_parser_extracts_records():
    entries = SetupapiForensicParser.parse_log_text(SAMPLE_SETUPAPI_LOG)
    assert len(entries) == 2
    assert "VID_303A" in entries[0].device_instance_id
    assert entries[0].status == "SUCCESS"
    assert entries[0].driver_inf_path is not None
    assert entries[1].status == "FAILURE"


# ============================================================================
# Topology Visualizer Tests
# ============================================================================

def test_topology_builder_tree_structure():
    devices = [
        _make_device(device_id="USB\\VID_303A&PID_1001\\ESP01", is_hid=True),
        _make_device(device_id="USB\\VID_0951&PID_1666\\STORE01", is_hid=False, driver_service="usbstor"),
    ]
    tree = USBTopologyBuilder.build_tree(devices)
    assert tree["id"] == "root_controller"
    assert len(tree["children"]) >= 2
    hub_types = [c["label"] for c in tree["children"]]
    assert any("HID" in h for h in hub_types)
    assert any("Storage" in h for h in hub_types)


# ============================================================================
# Web API Route Tests
# ============================================================================

@pytest.fixture
def test_client(tmp_path):
    svc = PortWatchService(use_mock=True, engagement_name="NextGen API Test")
    svc.output_dir = tmp_path / "reports"
    svc.output_dir.mkdir(parents=True, exist_ok=True)
    app = create_app(service=svc)
    return TestClient(app)


def test_api_topology_endpoint(test_client):
    res = test_client.get("/api/recon/topology")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert "topology" in data


def test_api_quarantine_dry_run(test_client):
    payload = {
        "device_id": "USB\\VID_303A&PID_1001\\MOCK_ATTACK",
        "spoof_score": 0.85,
        "reason": "Simulated rogue BadUSB test",
    }
    res = test_client.post("/api/recon/quarantine", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["quarantine_record"]["action"] == "simulated_disable"


def test_api_keystroke_simulation(test_client):
    payload = {"char_count": 30, "fixed_delay_ms": 9.0}
    res = test_client.post("/api/recon/keystroke/simulate", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["attack_detected"] is True
    assert data["kpm"] > 1000.0
