"""Tests for Canary Tripwire, USBGuard-style Exporter, & Velociraptor-style Artifact Hunt."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from portwatch.canary_and_hunt import (
    check_usb_canary_tripwire,
    deploy_usb_canary,
    export_usbguard_style_rules,
    run_usb_artifact_hunt,
)
from portwatch.models import RiskLevel, USBDevice
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


def test_canary_tripwire_detects_copy_to_removable_drive(tmp_path: Path):
    monitored = tmp_path / "finance"
    usb_mount = tmp_path / "usb_drive"
    usb_mount.mkdir()

    rec = deploy_usb_canary(monitored)
    assert Path(rec["path"]).exists()

    # Clean state: 0 findings
    assert check_usb_canary_tripwire(rec, removable_roots=[usb_mount]) == []

    # Simulate data exfiltration by copying canary into a subfolder on removable drive
    sub = usb_mount / "backup"
    sub.mkdir()
    copied = sub / rec["filename"]
    copied.write_text(Path(rec["path"]).read_text(encoding="utf-8"), encoding="utf-8")

    hits = check_usb_canary_tripwire(rec, removable_roots=[usb_mount])
    assert len(hits) == 1
    assert hits[0].risk_level == RiskLevel.CRITICAL
    assert "T1052.001" in hits[0].mitre_techniques[0]


def test_usbguard_exporter_and_artifact_hunt():
    safe = USBDevice(
        device_id="USB\\VID_046D&PID_C52B\\S1",
        vendor_id="046D",
        product_id="C52B",
        friendly_name="Logitech Receiver",
        manufacturer="Logitech",
        serial_number="S1",
        driver_service="HidUsb",
        is_hid=True,
    )
    storage = USBDevice(
        device_id="USBSTOR\\DISK&VEN_KINGSTON\\S2",
        vendor_id="0951",
        product_id="1666",
        friendly_name="Kingston",
        manufacturer="Kingston",
        serial_number="S2",
        driver_service="USBSTOR",
    )
    rules = export_usbguard_style_rules([safe, storage])
    assert len(rules) == 1
    assert 'allow id 046d:c52b serial "S1"' in rules[0]

    hunt = run_usb_artifact_hunt(use_mock=True)
    assert hunt["total_artifacts"] >= 2


def test_api_canary_and_hunt_endpoints(tmp_path: Path):
    svc = PortWatchService(use_mock=True)
    svc.output_dir = tmp_path
    app = create_app(service=svc)
    client = TestClient(app)

    res_dep = client.post("/api/assessment/canary/deploy")
    assert res_dep.status_code == 200
    assert res_dep.json()["canary"]["canary_id"].startswith("PW-CANARY-")

    res_chk = client.post("/api/assessment/canary/check")
    assert res_chk.status_code == 200

    res_hunt = client.get("/api/assessment/hunt")
    assert res_hunt.status_code == 200
    assert "artifact_hunt" in res_hunt.json()
    assert "usbguard_rules" in res_hunt.json()
