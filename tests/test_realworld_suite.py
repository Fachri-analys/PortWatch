"""Tests for Real-World Enterprise Capabilities:
  - Post-unplug LNK forensics & process/user attribution
  - Non-USB physical vectors (DMA, Bluetooth HID, SD/MMC)
  - Offline store-and-forward queue on FleetAgent
  - Just-in-Time (JIT) USB access workflow & Peer-Group anomaly detection
  - Two-way SOAR TicketConnector & Windows Service / PyInstaller helpers
"""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from portwatch.agent import AgentConfig, PortWatchFleetAgent
from portwatch.fleet_controller import FleetController
from portwatch.models import RiskLevel, USBDevice
from portwatch.physical_vectors import analyze_non_usb_physical_vectors
from portwatch.post_unplug_forensics import analyze_post_unplug_forensics, scan_recent_lnk_for_unplugged_drives
from portwatch.service import PortWatchService
from portwatch.soar_ticketing import TicketConnector
from portwatch.web.app import create_app
from portwatch.win_service import generate_pyinstaller_build_command, generate_windows_service_commands


def test_post_unplug_lnk_forensics_detects_removed_drive_paths(tmp_path: Path):
    lnk = tmp_path / "gaji_karyawan.xlsx.lnk"
    lnk.write_bytes(b"\x4c\x00\x00\x00" + b"E:\\rahasia\\gaji_karyawan.xlsx\x00")
    c_lnk = tmp_path / "local_doc.docx.lnk"
    c_lnk.write_bytes(b"\x4c\x00\x00\x00" + b"C:\\Users\\admin\\local_doc.docx\x00")

    hits = scan_recent_lnk_for_unplugged_drives(recent_dir=tmp_path, fixed_drives={"C"})
    assert len(hits) == 1
    assert hits[0].target_path.startswith("E:\\rahasia\\gaji_karyawan.xlsx")

    findings, _ = analyze_post_unplug_forensics(recent_dir=tmp_path, fixed_drives={"C"}, use_mock=True)
    assert len(findings) == 2  # LNK + mocked 4688 attribution


def test_non_usb_physical_vectors_detects_bth_hid_and_sd_reader():
    bth_kbd = USBDevice(
        device_id="BTHENUM\\{00001124-0000-1000-8000-00805F9B34FB}\\DEV_01",
        vendor_id="046D",
        product_id="B342",
        friendly_name="Bluetooth HID Keyboard",
        manufacturer="Generic",
        serial_number="BT01",
        is_hid=True,
        status="OK",
        allowlist_match=False,
    )
    sd_reader = USBDevice(
        device_id="SD\\DISK&VEN_GENERIC\\001",
        vendor_id=None,
        product_id=None,
        friendly_name="Integrated SDXC Card Reader",
        manufacturer="Realtek",
        serial_number="SD01",
        driver_service="sffdisk",
        status="OK",
        allowlist_match=False,
    )
    findings = analyze_non_usb_physical_vectors([bth_kbd, sd_reader], use_mock=True)
    assert len(findings) == 3  # DMA mock + BTH HID + SD/MMC


def test_agent_offline_store_and_forward_queue(tmp_path: Path, monkeypatch):
    qfile = tmp_path / "outbox.jsonl"
    cfg = AgentConfig(
        controller_url="http://127.0.0.1:9999",
        agent_id="AGT-OFFLINE",
        offline_queue_path=str(qfile),
    )
    agent = PortWatchFleetAgent(cfg)

    def fail_urlopen(*args, **kwargs):
        raise OSError("controller unreachable")

    monkeypatch.setattr("urllib.request.urlopen", fail_urlopen)
    res = agent._post_json("http://127.0.0.1:9999/api/fleet/events", {"event_type": "usb_arrival"})
    assert res is None
    assert qfile.exists()

    replayed: list[str] = []

    def ok_post(url, data, queue_on_failure=True):
        replayed.append(url)
        return {"status": "success"}

    monkeypatch.setattr(agent, "_post_json", ok_post)
    count = agent._flush_offline_queue()
    assert count == 1
    assert not qfile.exists()


def test_fleet_jit_workflow_and_peer_group_anomalies():
    ctrl = FleetController()
    ctrl.enroll_endpoint("A1", "FIN-01", "Win11", "10.0.0.1", "DEFAULT_CORP_ENROLL_TOKEN")
    ctrl.enroll_endpoint("A2", "FIN-02", "Win11", "10.0.0.2", "DEFAULT_CORP_ENROLL_TOKEN")
    ctrl.enroll_endpoint("A3", "FIN-03", "Win11", "10.0.0.3", "DEFAULT_CORP_ENROLL_TOKEN")

    ctrl.record_endpoint_inventory("A1", ["046D:C52B", "413C:2113"])
    ctrl.record_endpoint_inventory("A2", ["046D:C52B", "413C:2113"])
    ctrl.record_endpoint_inventory("A3", ["046D:C52B", "303A:1001"])  # Rare ESP32 outlier

    anomalies = ctrl.detect_peer_group_anomalies(rarity_threshold=0.34)
    assert len(anomalies) == 1
    assert anomalies[0]["vid_pid"] == "303A:1001"
    assert anomalies[0]["hostname"] == "FIN-03"

    jit = ctrl.request_jit_access("A3", "0951:1666", "Kingston Flash", "Transfer audit logs", duration_minutes=30)
    assert jit.status == "pending"
    ok, approved = ctrl.approve_jit_access(jit.request_id, reviewed_by="soc-lead")
    assert ok is True and approved is not None and approved.status == "approved"
    assert "0951:1666" in ctrl.get_policy_dict()["global_allowlist"]


def test_soar_ticket_connector_and_api_endpoints():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    res_deep = client.post("/api/assessment/deep-forensics")
    assert res_deep.status_code == 200
    assert res_deep.json()["findings_count"] >= 1

    res_open = client.post("/api/assessment/tickets/open")
    assert res_open.status_code == 200
    tid = res_open.json()["ticket"]["ticket_id"]

    res_close = client.post(f"/api/assessment/tickets/{tid}/close")
    assert res_close.status_code == 200
    assert res_close.json()["ticket_status"] == "closed"


def test_packaging_and_windows_service_helpers():
    cmds = generate_windows_service_commands("C:\\PortWatch\\portwatch.exe", server_url="https://soc.local:8443")
    assert "sc.exe create PortWatchAgent" in cmds["install"]
    assert "https://soc.local:8443" in cmds["install"]
    build_cmd = generate_pyinstaller_build_command()
    assert "pyinstaller --noconfirm --onefile" in build_cmd


def test_jit_persists_in_sqlite_and_browser_cookie_auth(tmp_path: Path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from portwatch.auth import SecurityManager, UserRole
    from portwatch.db.database import Base

    db_file = tmp_path / "jit_persist.db"
    eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    TestSession = sessionmaker(bind=eng, autocommit=False, autoflush=False)

    c1 = FleetController(persist=True, session_factory=TestSession)
    c1.enroll_endpoint("A-JIT", "PC-USER-1", "Windows 11", "10.0.1.5", "DEFAULT_CORP_ENROLL_TOKEN")
    jit = c1.request_jit_access("A-JIT", "0951:1666", "Flashdisk", "Audit log copy", duration_minutes=30)
    c1.approve_jit_access(jit.request_id, reviewed_by="soc-admin")

    c2 = FleetController(persist=True, session_factory=TestSession)
    assert jit.request_id in c2.jit_requests
    assert "0951:1666" in c2.get_active_jit_allowlist()

    sec = SecurityManager(auth_enabled=True)
    sec.register_api_key("browser-admin-key", principal_id="soc-web", role=UserRole.ADMIN)
    app = create_app(service=PortWatchService(use_mock=True), security_manager=sec)
    client = TestClient(app)

    assert client.get("/api/auth/status").json()["authenticated"] is False
    assert client.post("/api/fleet/dispatch", json={"all_online": True}).status_code == 401

    login_res = client.post("/api/auth/login", json={"api_key": "browser-admin-key"})
    assert login_res.status_code == 200
    assert client.get("/api/auth/status").json()["authenticated"] is True
    assert client.post("/api/fleet/dispatch", json={"all_online": True}).status_code == 200


def test_ui_controls_and_active_defense_user_notice():
    from portwatch.active_defense import ActiveDefenseManager

    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    findings_html = client.get("/findings").text
    assert "Deep Forensics (LNK/DMA/BTH)" in findings_html
    assert "Open Incident Ticket" in findings_html

    fleet_html = client.get("/fleet").text
    assert "Auto-Refresh: OFF" in fleet_html
    assert "Ajukan Izin JIT (30m)" in fleet_html

    mgr = ActiveDefenseManager(dry_run=True)
    dev = USBDevice(
        device_id="USB\\VID_303A&PID_1001\\SPOOF",
        vendor_id="303A",
        product_id="1001",
        friendly_name="Fake Keyboard",
        manufacturer="Generic",
        serial_number="SPOOF",
        is_hid=True,
        allowlist_match=False,
    )
    rec = mgr.evaluate_and_enforce(dev, spoof_score=0.9)
    assert "izin sementara (JIT)" in rec.user_notice


def test_agent_heartbeat_sends_observed_vid_pids_and_expired_jit_is_revoked(monkeypatch):
    cfg = AgentConfig(agent_id="AGT-HB-VP", controller_url="http://127.0.0.1:8000")
    agent = PortWatchFleetAgent(cfg)
    agent.device_watcher._known_devices["USB\\VID_046D&PID_C52B\\1"] = USBDevice(
        device_id="USB\\VID_046D&PID_C52B\\1",
        vendor_id="046D",
        product_id="C52B",
        friendly_name="Logitech",
        manufacturer="Logitech",
        serial_number="1",
    )
    sent: list[dict] = []

    def fake_post(url, data):
        sent.append(data)
        return {"status": "success", "policy": {}, "pending_jobs": []}

    monkeypatch.setattr(agent, "_post_json", fake_post)
    agent.send_heartbeat()
    assert sent[0]["observed_vid_pids"] == ["046D:C52B"]

    ctrl = FleetController()
    ctrl.enroll_endpoint("A-EXP", "PC-EXP", "Win11", "10.0.0.9", "DEFAULT_CORP_ENROLL_TOKEN")
    jit = ctrl.request_jit_access("A-EXP", "0951:1666", "Flash", "Temp", duration_minutes=10)
    ctrl.approve_jit_access(jit.request_id)
    jit.expires_at = "2020-01-01T00:00:00+00:00"
    assert "0951:1666" not in ctrl.get_policy_dict()["global_allowlist"]
    assert jit.status == "expired"


