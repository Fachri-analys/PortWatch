"""Unit and integration tests for PortWatch Web Dashboard and API routes."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


@pytest.fixture
def test_client(tmp_path):
    svc = PortWatchService(use_mock=True, engagement_name="Web Test Engagement", operator="Web Tester")
    svc.output_dir = tmp_path / "reports"
    svc.output_dir.mkdir(parents=True, exist_ok=True)
    app = create_app(service=svc)
    return TestClient(app)


def test_security_headers(test_client):
    res = test_client.get("/")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"


def test_html_views(test_client):
    views = ["/", "/devices", "/controls", "/findings", "/events", "/scenarios", "/reports"]
    for path in views:
        res = test_client.get(path)
        assert res.status_code == 200
        assert "PortWatch" in res.text


def test_api_recon_endpoints(test_client):
    # 1. Readiness
    res_ready = test_client.get("/api/recon/readiness")
    assert res_ready.status_code == 200
    data = res_ready.json()
    assert "hostname" in data

    # 2. USB Scan (force mock)
    res_scan = test_client.post("/api/recon/usb/scan", json={"use_mock": True})
    assert res_scan.status_code == 200
    scan_data = res_scan.json()
    assert scan_data["status"] == "success"
    assert scan_data["device_count"] > 0

    # 3. HID Assess
    res_hid = test_client.post("/api/recon/hid/assess")
    assert res_hid.status_code == 200
    assert res_hid.json()["status"] == "success"

    # 4. Devices GET
    res_devs = test_client.get("/api/recon/devices")
    assert res_devs.status_code == 200
    assert len(res_devs.json()) > 0


def test_api_assessment_endpoints(test_client):
    # 1. Controls validation
    res_ctrl = test_client.post("/api/assessment/controls/validate")
    assert res_ctrl.status_code == 200
    ctrl_data = res_ctrl.json()
    assert ctrl_data["total_checks"] > 0

    # 2. Add scenario
    res_sc = test_client.post(
        "/api/assessment/scenarios",
        json={
            "name": "API Test Scenario",
            "description": "Integration test",
            "expected_detection": True,
            "actual_detection": True,
            "evidence": "Observed in test",
        },
    )
    assert res_sc.status_code == 200
    assert res_sc.json()["scenario"]["name"] == "API Test Scenario"

    # 3. Verify pending scenario via web endpoint
    res_sc_pending = test_client.post(
        "/api/assessment/scenarios",
        json={
            "name": "Pending Verification Test",
            "expected_detection": True,
        },
    )
    assert res_sc_pending.status_code == 200
    assert res_sc_pending.json()["scenario"]["verification_status"] == "Pending verification"

    res_verify_sc = test_client.post(
        "/api/assessment/scenarios/1/verify",
        json={"actual_detection": False, "evidence": "No alert in SIEM"},
    )
    assert res_verify_sc.status_code == 200
    assert res_verify_sc.json()["scenario"]["verification_status"] == "Verified: not detected"

    # 4. Detection evaluation
    res_eval = test_client.post("/api/assessment/scenarios/evaluate")
    assert res_eval.status_code == 200
    assert res_eval.json()["verified_total"] == 2

    # 4. Generate reports & verify integrity
    res_rep = test_client.post("/api/assessment/reports/generate")
    assert res_rep.status_code == 200
    assert "artifacts" in res_rep.json()

    res_verify = test_client.get("/api/assessment/integrity/verify")
    assert res_verify.status_code == 200
    assert res_verify.json()["all_valid"] is True



def test_websocket_stream_events(test_client):
    """Verify WebSocket connection and bidirectional communication."""
    with test_client.websocket_connect("/ws/events") as websocket:
        welcome = websocket.receive_json()
        assert welcome["type"] == "connection_established"
        assert "PortWatch" in welcome["message"]

        websocket.send_text("ping")
        resp = websocket.receive_text()
        assert resp == "pong"
