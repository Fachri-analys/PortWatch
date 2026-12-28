"""Tests for PortWatch Enterprise & Cross-Platform Upgrades (Tahap 1-4)."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from portwatch.agent import AgentConfig, PortWatchFleetAgent
from portwatch.auth import SecurityManager, UserRole
from portwatch.db.database import Base
from portwatch.fleet_controller import FleetController
from portwatch.rules import load_rules
from portwatch.service import PortWatchService
from portwatch.usb_recon import _enumerate_linux_usb_devices
from portwatch.usb_vendors import lookup_vendor_name
from portwatch.web.app import create_app


def test_fleet_controller_persists_to_sqlite(tmp_path: Path):
    db_file = tmp_path / "fleet_test.db"
    eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    TestSession = sessionmaker(bind=eng, autocommit=False, autoflush=False)

    ctrl1 = FleetController(persist=True, session_factory=TestSession)
    ok, _, _ = ctrl1.enroll_endpoint("AGT-DB-1", "PC-AUDIT-01", "Windows 11", "10.10.1.5", "DEFAULT_CORP_ENROLL_TOKEN")
    assert ok is True
    disp = ctrl1.dispatch_scan_by_ip(target_ips=["10.10.1.5"], use_mock=True)
    assert disp["dispatched_count"] == 1
    job_id = disp["jobs"][0].job_id

    # Recreate controller from same DB -> state must survive restart
    ctrl2 = FleetController(persist=True, session_factory=TestSession)
    assert "AGT-DB-1" in ctrl2.endpoints
    assert ctrl2.endpoints["AGT-DB-1"].ip_address == "10.10.1.5"
    assert job_id in ctrl2.scan_jobs
    assert len(ctrl2.get_fleet_logs(ip_address="10.10.1.5")) >= 1


def test_fleet_dispatch_requires_auth_when_enabled():
    sec = SecurityManager(auth_enabled=True)
    sec.register_api_key("op-secret-key", principal_id="analyst1", role=UserRole.OPERATOR)
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc, security_manager=sec)
    client = TestClient(app)

    # Unauthenticated dispatch must be rejected with 401
    res_unauth = client.post("/api/fleet/dispatch", json={"all_online": True})
    assert res_unauth.status_code == 401

    # Authenticated operator passes auth check (400 because all_online with 0 endpoints -> no, dispatch returns 0)
    res_auth = client.post(
        "/api/fleet/dispatch",
        headers={"X-API-Key": "op-secret-key"},
        json={"all_online": True},
    )
    assert res_auth.status_code == 200


def test_agent_verifies_hmac_job_signature():
    ctrl = FleetController(valid_enrollment_tokens=["MY-CORP-TOKEN"])
    ctrl.enroll_endpoint("AGT-HMAC", "HOST-1", "Windows 11", "192.168.1.40", "MY-CORP-TOKEN")
    disp = ctrl.dispatch_scan_by_ip(target_ips=["192.168.1.40"], use_mock=True)
    pending = ctrl.pop_pending_jobs("AGT-HMAC")
    assert len(pending) == 1
    job = pending[0]
    assert "signature" in job

    agent = PortWatchFleetAgent(AgentConfig(agent_id="AGT-HMAC", enrollment_token="MY-CORP-TOKEN"))
    assert agent._verify_job_signature(job) is True

    tampered = dict(job)
    tampered["signature"] = "0" * 64
    assert agent._verify_job_signature(tampered) is False


def test_structured_allowlist_filters_expired_entries(tmp_path: Path):
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        json.dumps({
            "usb_allowlist": [
                "046D:C52B",
                {
                    "match": "1050:0407",
                    "owner": "Budi",
                    "reason": "YubiKey SOC",
                    "ticket_id": "CHG-101",
                    "expires_at": "2099-12-31T23:59:59Z",
                },
                {
                    "match": "0951:1666",
                    "owner": "VendorX",
                    "reason": "Temporary maintenance",
                    "ticket_id": "CHG-099",
                    "expires_at": "2020-01-01T00:00:00Z",
                },
            ]
        }),
        encoding="utf-8",
    )
    rs = load_rules(rules_file)
    assert "046D:C52B" in rs.usb_allowlist
    assert "1050:0407" in rs.usb_allowlist
    assert "0951:1666" not in rs.usb_allowlist
    assert len(rs.allowlist_entries) == 3


def test_offline_usb_vendor_lookup_and_linux_sysfs(tmp_path: Path):
    assert lookup_vendor_name("1050") == "Yubico.com"
    assert lookup_vendor_name("303a") == "Espressif Systems"

    dev_dir = tmp_path / "1-1"
    dev_dir.mkdir()
    (dev_dir / "idVendor").write_text("1050\n", encoding="utf-8")
    (dev_dir / "idProduct").write_text("0407\n", encoding="utf-8")
    (dev_dir / "product").write_text("YubiKey OTP+FIDO+CCID\n", encoding="utf-8")
    (dev_dir / "serial").write_text("12345678\n", encoding="utf-8")
    (dev_dir / "bDeviceClass").write_text("03\n", encoding="utf-8")

    devices = _enumerate_linux_usb_devices(sysfs_root=tmp_path)
    assert len(devices) == 1
    assert devices[0].vendor_id == "1050"
    assert devices[0].manufacturer == "Yubico.com"
    assert devices[0].is_hid is True


def test_oneshot_cli_scan_executes_cleanly():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from main import run_oneshot_scan

    res = run_oneshot_scan(use_mock=True, export_reports=False, quiet=True)
    assert res["summary"]["device_count"] >= 1
    assert res["summary"]["finding_count"] >= 1


def test_fleet_dispatch_rejects_invalid_scan_types():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    res = client.post(
        "/api/fleet/dispatch",
        json={"all_online": True, "scan_types": ["invalid_module"]},
    )
    assert res.status_code == 400
    assert "Unsupported scan_types" in res.json()["detail"]
