"""Unit tests for PortWatchService."""
from pathlib import Path

import pytest
from portwatch.service import PortWatchService


@pytest.fixture
def service(tmp_path):
    svc = PortWatchService(use_mock=True, engagement_name="Test Engagement", operator="Test Analyst")
    svc.output_dir = tmp_path / "reports"
    svc.output_dir.mkdir(parents=True, exist_ok=True)
    return svc


def test_service_initialization(service):
    readiness = service.get_readiness_info()
    assert "is_windows" in readiness
    assert "python_version" in readiness
    assert service.session.engagement_name == "Test Engagement"


def test_usb_recon_and_hid_assessment(service):
    devices = service.run_usb_recon(use_mock=True)
    assert len(devices) > 0
    assert len(service.session.devices) == len(devices)

    findings = service.run_hid_assessment()
    assert isinstance(findings, list)
    assert len(service.session.findings) >= len(findings)


def test_control_validation(service):
    results = service.run_control_validation()
    assert isinstance(results, list)
    assert len(results) > 0
    assert len(service.session.control_checks) == len(results)


def test_event_investigation(service):
    events = service.run_event_investigation(log_name="System", max_records=50, use_mock=True)
    assert isinstance(events, list)
    assert len(events) > 0
    assert len(service.session.events) == len(events)


def test_attack_scenario_and_evaluation(service):
    scenario = service.record_attack_scenario(
        name="Test BadUSB Injection",
        description="Harmless simulation",
        expected_detection=True,
        actual_detection=True,
        evidence="SIEM Event 20001 observed",
    )
    assert scenario.name == "Test BadUSB Injection"
    assert len(service.session.detection_scenarios) == 1

    metrics = service.run_detection_evaluation()
    assert metrics["verified_total"] == 1
    assert metrics["true_positive"] == 1


def test_baseline_and_drift(service):
    service.run_usb_recon(use_mock=True)
    service.run_control_validation()

    baseline_path = service.save_baseline_snapshot()
    assert baseline_path.exists()

    drift = service.compare_baseline_snapshot(baseline_path)
    # Comparing identical run produces zero drift
    assert len(drift) == 0


def test_reports_and_custody(service):
    service.run_usb_recon(use_mock=True)
    service.run_hid_assessment()

    artifacts = service.generate_all_reports()
    assert Path(artifacts["html_report"]).exists()
    assert Path(artifacts["json_export"]).exists()
    assert Path(artifacts["manifest"]).exists()

    verify_results = service.verify_integrity()
    assert len(verify_results) >= 3
    assert all(r["ok"] for r in verify_results)
