"""Unit and Integration Tests for Enterprise Fleet Scalability.

Covers:
  - FleetController: enrollment verification, heartbeat beaconing, global policy distribution
  - PortWatchFleetAgent: headless daemon lifecycle, arrival alert dispatching
  - SIEMFormatter: Elastic Common Schema (ECS 8.x) & Splunk CIM mappings
  - Central Fleet REST API endpoints (/api/fleet/enroll, /heartbeat, /events, /policy, /summary)
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from portwatch.agent import AgentConfig, PortWatchFleetAgent
from portwatch.fleet_controller import FleetController, FleetEndpoint
from portwatch.models import ConfidenceLevel, Finding, RiskLevel, USBDevice
from portwatch.service import PortWatchService
from portwatch.siem_formatter import SIEMFormatter
from portwatch.web.app import create_app


# ============================================================================
# Fleet Controller Core Tests
# ============================================================================

def test_fleet_controller_enrollment_success():
    ctrl = FleetController(valid_enrollment_tokens=["CORP-SECRET-123"])
    ok, msg, policy = ctrl.enroll_endpoint(
        agent_id="AGENT-001",
        hostname="WS-FINANCE-01",
        os_info="Windows 11 Pro",
        ip_address="192.168.1.50",
        enrollment_token="CORP-SECRET-123",
    )
    assert ok is True
    assert "successfully" in msg.lower()
    assert "auto_quarantine" in policy
    assert "AGENT-001" in ctrl.endpoints
    assert ctrl.endpoints["AGENT-001"].hostname == "WS-FINANCE-01"


def test_fleet_controller_enrollment_invalid_token():
    ctrl = FleetController(valid_enrollment_tokens=["CORP-SECRET-123"])
    ok, msg, policy = ctrl.enroll_endpoint(
        agent_id="AGENT-002",
        hostname="ROGUE-PC",
        os_info="Linux",
        ip_address="10.0.0.99",
        enrollment_token="WRONG-TOKEN",
    )
    assert ok is False
    assert "invalid" in msg.lower()
    assert "AGENT-002" not in ctrl.endpoints


def test_fleet_controller_heartbeat_and_policy_push():
    ctrl = FleetController()
    ctrl.enroll_endpoint(
        agent_id="AGENT-003",
        hostname="LAPTOP-DEV",
        os_info="Windows 11",
        ip_address="10.0.0.12",
        enrollment_token="DEFAULT_CORP_ENROLL_TOKEN",
    )

    # Server updates global allowlist
    ctrl.update_global_allowlist(["046D:C52B", "USB\\VID_0951&PID_1666\\*"])
    ctrl.set_quarantine_mode(True)

    # Agent heartbeats and receives new policy
    ok, policy = ctrl.process_heartbeat(
        agent_id="AGENT-003",
        status="healthy",
        active_devices_count=3,
        quarantined_count=1,
    )
    assert ok is True
    assert policy["auto_quarantine"] is True
    assert len(policy["global_allowlist"]) == 2
    assert ctrl.endpoints["AGENT-003"].quarantined_count == 1


# ============================================================================
# SIEM Formatter (ECS & Splunk CIM) Tests
# ============================================================================

def test_siem_formatter_elastic_ecs():
    dev = USBDevice(
        device_id="USB\\VID_303A&PID_1001\\BADUSB",
        vendor_id="303A",
        product_id="1001",
        friendly_name="BadUSB ESP32",
        manufacturer="Espressif",
        serial_number="123456",
        is_hid=True,
    )
    finding = Finding(
        module="hid_assessment",
        title="Rogue Microcontroller Input Device",
        description="ESP32 enumerating as keyboard",
        risk_level=RiskLevel.HIGH,
        confidence=ConfidenceLevel.LIKELY,
        mitre_techniques=["T1200"],
    )
    ecs = SIEMFormatter.to_elastic_common_schema(
        event_name="usb_security_alert",
        message="Unauthorized BadUSB insertion detected",
        severity_label="high",
        hostname="CORP-PC-01",
        device=dev,
        finding=finding,
    )
    assert ecs["ecs"]["version"] == "8.11.0"
    assert ecs["host"]["name"] == "CORP-PC-01"
    assert ecs["usb"]["vendor_id"] == "303A"
    assert ecs["vulnerability"]["severity"] == "high"
    assert ecs["threat"]["technique"][0]["id"] == "T1200"


def test_siem_formatter_splunk_cim():
    cim = SIEMFormatter.to_splunk_cim(
        action="blocked",
        hostname="ENDPOINT-09",
        severity="high",
        device_id="USB\\VID_16C0&PID_0483\\TEST",
        vendor_id="16C0",
        product_id="0483",
        signature="Teensy BadUSB Attack",
    )
    assert cim["action"] == "blocked"
    assert cim["dvc_nt_host"] == "ENDPOINT-09"
    assert cim["vendor_product"] == "PortWatch Endpoint Defense"
    assert "usb" in cim["tag"]


# ============================================================================
# Central Fleet REST API Route Tests
# ============================================================================

@pytest.fixture
def test_client(tmp_path):
    svc = PortWatchService(use_mock=True, engagement_name="Fleet API Test")
    svc.output_dir = tmp_path / "reports"
    svc.output_dir.mkdir(parents=True, exist_ok=True)
    svc.fleet_controller = FleetController()
    app = create_app(service=svc)
    return TestClient(app)


def test_api_fleet_enroll_success(test_client):
    payload = {
        "agent_id": "API-AGENT-100",
        "hostname": "FINANCE-PC",
        "os_info": "Windows 11",
        "ip_address": "192.168.10.20",
        "enrollment_token": "DEFAULT_CORP_ENROLL_TOKEN",
        "version": "1.0.0",
    }
    res = test_client.post("/api/fleet/enroll", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert "policy" in data


def test_api_fleet_enroll_forbidden(test_client):
    payload = {
        "agent_id": "ROGUE-AGENT",
        "hostname": "UNKNOWN",
        "os_info": "Linux",
        "ip_address": "1.2.3.4",
        "enrollment_token": "UNAUTHORIZED_TOKEN",
    }
    res = test_client.post("/api/fleet/enroll", json=payload)
    assert res.status_code == 403


def test_api_fleet_heartbeat(test_client):
    # Enroll first
    enroll_payload = {
        "agent_id": "API-AGENT-200",
        "hostname": "HR-DESKTOP",
        "os_info": "Windows 10",
        "ip_address": "192.168.10.21",
        "enrollment_token": "DEFAULT_CORP_ENROLL_TOKEN",
    }
    test_client.post("/api/fleet/enroll", json=enroll_payload)

    hb_payload = {
        "agent_id": "API-AGENT-200",
        "status": "healthy",
        "active_devices_count": 2,
        "quarantined_count": 0,
    }
    res = test_client.post("/api/fleet/heartbeat", json=hb_payload)
    assert res.status_code == 200
    assert res.json()["status"] == "success"


def test_api_fleet_events_and_summary(test_client):
    event_payload = {
        "agent_id": "API-AGENT-200",
        "event_type": "usb_arrival",
        "hostname": "HR-DESKTOP",
        "device": {"device_id": "USB\\VID_046D&PID_C52B\\01", "friendly_name": "Logitech Receiver"},
    }
    res_ev = test_client.post("/api/fleet/events", json=event_payload)
    assert res_ev.status_code == 200

    res_sum = test_client.get("/api/fleet/summary")
    assert res_sum.status_code == 200
    data = res_sum.json()
    assert data["total_security_events"] >= 1


def test_api_fleet_policy_update(test_client):
    policy_payload = {
        "auto_quarantine": True,
        "global_allowlist": ["046D:C52B", "1532:0084"],
    }
    res = test_client.post("/api/fleet/policy", json=policy_payload)
    assert res.status_code == 200
    data = res.json()
    assert data["policy"]["auto_quarantine"] is True
    assert len(data["policy"]["global_allowlist"]) == 2


def test_fleet_controller_dispatch_by_ip_and_complete():
    ctrl = FleetController()
    ctrl.enroll_endpoint("AGT-1", "LAPTOP-A", "Windows 11", "192.168.1.10", "DEFAULT_CORP_ENROLL_TOKEN")
    ctrl.enroll_endpoint("AGT-2", "LAPTOP-B", "Windows 11", "192.168.1.20", "DEFAULT_CORP_ENROLL_TOKEN")

    res = ctrl.dispatch_scan_by_ip(target_ips=["192.168.1.20", "192.168.1.99", "bad-ip"])
    assert res["dispatched_count"] == 1
    assert res["not_found_ips"] == ["192.168.1.99"]
    assert res["invalid_ips"] == ["bad-ip"]

    # Only AGT-2 should receive the job
    assert ctrl.pop_pending_jobs("AGT-1") == []
    jobs_2 = ctrl.pop_pending_jobs("AGT-2")
    assert len(jobs_2) == 1
    job_id = jobs_2[0]["job_id"]

    # Agent ID mismatch is rejected
    ok_bad, _ = ctrl.complete_scan_job(job_id, "AGT-1", "completed")
    assert ok_bad is False

    ok_good, _ = ctrl.complete_scan_job(
        job_id,
        "AGT-2",
        "completed",
        result_summary={"devices": 4, "findings": 1},
        saved_artifacts=["C:\\PortWatch\\reports\\portwatch_report.html"],
        logs=["[12:00:00][INFO][LAPTOP-B / 192.168.1.20] Selesai."],
    )
    assert ok_good is True
    assert len(ctrl.get_jobs(ip_address="192.168.1.20")) == 1
    assert any("192.168.1.20" in e.ip_address for e in ctrl.get_fleet_logs(ip_address="192.168.1.20"))


def test_api_fleet_dispatch_heartbeat_complete_and_view(test_client):
    test_client.post("/api/fleet/enroll", json={
        "agent_id": "API-AGENT-300",
        "hostname": "LAPTOP-SOC-03",
        "os_info": "Windows 11",
        "ip_address": "192.168.10.33",
        "enrollment_token": "DEFAULT_CORP_ENROLL_TOKEN",
    })

    res_disp = test_client.post("/api/fleet/dispatch", json={
        "target_ips": ["192.168.10.33"],
        "export_reports": True,
        "use_mock": True,
    })
    assert res_disp.status_code == 200
    assert res_disp.json()["dispatched_count"] == 1

    # Heartbeat delivers pending job to target agent
    res_hb = test_client.post("/api/fleet/heartbeat", json={
        "agent_id": "API-AGENT-300",
        "status": "healthy",
        "active_devices_count": 3,
        "quarantined_count": 0,
    })
    assert res_hb.status_code == 200
    pending = res_hb.json()["pending_jobs"]
    assert len(pending) == 1
    job_id = pending[0]["job_id"]

    # Complete job
    res_comp = test_client.post(f"/api/fleet/jobs/{job_id}/complete", json={
        "agent_id": "API-AGENT-300",
        "status": "completed",
        "result_summary": {"devices": 3, "findings": 2, "controls": 12},
        "saved_artifacts": ["reports/portwatch_report.html"],
        "logs": ["[01:00:00][INFO][LAPTOP-SOC-03 / 192.168.10.33] Selesai."],
    })
    assert res_comp.status_code == 200

    # Filter jobs & logs by IP
    jobs_res = test_client.get("/api/fleet/jobs?ip=192.168.10.33")
    assert jobs_res.status_code == 200
    assert len(jobs_res.json()) == 1
    assert jobs_res.json()[0]["saved_artifacts"] == ["reports/portwatch_report.html"]

    logs_res = test_client.get("/api/fleet/logs?ip=192.168.10.33")
    assert logs_res.status_code == 200
    assert len(logs_res.json()) >= 1

    # Web UI /fleet renders cleanly
    view_res = test_client.get("/fleet")
    assert view_res.status_code == 200
    assert "192.168.10.33" in view_res.text
    assert "LAPTOP-SOC-03" in view_res.text


def test_agent_execute_scan_job_saves_locally(monkeypatch):
    cfg = AgentConfig(
        controller_url="http://127.0.0.1:8000",
        agent_id="AGENT-LOCAL-TEST",
        ip_address="192.168.1.77",
    )
    agent = PortWatchFleetAgent(cfg)
    posted: list[tuple[str, dict]] = []

    def fake_post(url, data):
        posted.append((url, data))
        return {"status": "success"}

    monkeypatch.setattr(agent, "_post_json", fake_post)
    agent._execute_scan_job({
        "job_id": "JOB-LOCAL1",
        "scan_types": ["usb_recon", "hid_assessment", "security_controls"],
        "export_reports": True,
        "use_mock": True,
    })

    assert len(posted) == 1
    url, payload = posted[0]
    assert url.endswith("/api/fleet/jobs/JOB-LOCAL1/complete")
    assert payload["status"] == "completed"
    assert len(payload["saved_artifacts"]) >= 3
    assert any("192.168.1.77" in line for line in payload["logs"])
