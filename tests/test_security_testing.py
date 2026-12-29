"""Tests for real Security Testing & Validation engine, Matrix, API, and Reporting."""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from portwatch import csv_export, json_export, report, security_testing
from portwatch.models import AssessmentSession, TestExecutionStatus
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


def test_default_matrix_starts_not_tested():
    tests = security_testing.build_default_test_matrix()
    assert len(tests) == len(security_testing.TEST_CATALOG)
    assert all(t.status == TestExecutionStatus.NOT_TESTED for t in tests)
    m = security_testing.compute_test_matrix(tests)
    assert m["total_tests"] == len(security_testing.TEST_CATALOG)
    assert m["executed_count"] == 0
    assert m["not_tested_count"] == len(security_testing.TEST_CATALOG)
    assert m["coverage_pct"] == 0.0
    assert m["pass_rate_pct"] is None


def test_execute_security_tests_requires_authorization():
    session = AssessmentSession()
    with pytest.raises(PermissionError):
        security_testing.execute_security_tests(session, authorized=False)


def test_execute_security_tests_rejects_unknown_test_id():
    session = AssessmentSession()
    with pytest.raises(ValueError):
        security_testing.execute_security_tests(session, authorized=True, test_ids=["nonexistent_test"])


def test_execute_real_local_security_tests():
    session = AssessmentSession(operator="QA-Tester", engagement_name="Local Validation")
    results = security_testing.execute_security_tests(
        session,
        authorized=True,
        authorized_by="QA-Tester",
    )
    assert len(results) == len(security_testing.TEST_CATALOG)
    valid_statuses = {
        TestExecutionStatus.PASS,
        TestExecutionStatus.FAIL,
        TestExecutionStatus.NOT_TESTED,
        TestExecutionStatus.ERROR,
    }
    for r in results:
        assert r.status in valid_statuses
        assert r.status != TestExecutionStatus.ERROR, f"{r.test_id} errored: {r.error_detail}"
        assert r.authorized is True
        assert r.executed_at != ""
        assert len(r.evidence) >= 1

    m = security_testing.compute_test_matrix(results)
    min_executed = 5 if sys.platform == "win32" else 4
    assert m["executed_count"] >= min_executed  # canary/Windows-only controls may be NOT TESTED
    assert m["coverage_pct"] > 0.0


def test_api_security_tests_and_reporting(tmp_path):
    svc = PortWatchService(use_mock=False, engagement_name="Validation Web Test", operator="Tester")
    svc.output_dir = tmp_path / "reports"
    svc.output_dir.mkdir(parents=True, exist_ok=True)
    client = TestClient(create_app(service=svc))

    # 1. GET /api/assessment/tests returns NOT TESTED matrix initially
    res_get = client.get("/api/assessment/tests")
    assert res_get.status_code == 200
    body = res_get.json()
    assert body["matrix"]["executed_count"] == 0
    assert body["matrix"]["not_tested_count"] == len(security_testing.TEST_CATALOG)

    # 2. POST /api/assessment/tests/run without authorization returns 403
    res_unauth = client.post("/api/assessment/tests/run", json={"authorized": False})
    assert res_unauth.status_code == 403

    # 3. POST /api/assessment/tests/run with authorization executes real checks
    res_run = client.post(
        "/api/assessment/tests/run",
        json={
            "authorized": True,
            "authorized_by": "Tester",
            "test_ids": ["usb_hid_inventory_audit", "keystroke_shield_telemetry_validation"],
        },
    )
    assert res_run.status_code == 200
    run_data = res_run.json()
    assert run_data["status"] == "success"
    assert run_data["matrix"]["executed_count"] == 2
    assert run_data["matrix"]["not_tested_count"] == len(security_testing.TEST_CATALOG) - 2

    # 4. /scenarios view renders updated Security Testing & Validation Matrix
    res_view = client.get("/scenarios")
    assert res_view.status_code == 200
    assert "Security Testing" in res_view.text

    # 5. Connected to HTML, CSV, and JSON reporting
    html_path = report.generate_html_report(svc.session, tmp_path / "report.html")
    assert "Security Testing &amp; Validation Matrix" in html_path.read_text(encoding="utf-8")

    csv_paths = csv_export.export_all(svc.session, tmp_path / "csv")
    assert any(p.name == "security_tests.csv" and p.exists() for p in csv_paths)

    json_path = json_export.export_json(svc.session, tmp_path / "session.json")
    assert "security_tests" in json_path.read_text(encoding="utf-8")
