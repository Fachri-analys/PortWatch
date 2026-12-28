import json

from portwatch import json_export
from portwatch.models import AssessmentSession, ConfidenceLevel, Finding, RiskLevel


def test_export_json_creates_valid_json(tmp_path):
    session = AssessmentSession(engagement_name="E1", operator="Op1")
    session.findings.append(
        Finding(module="m", title="t", description="d", risk_level=RiskLevel.HIGH,
                confidence=ConfidenceLevel.LIKELY)
    )
    path = json_export.export_json(session, tmp_path / "session.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["engagement_name"] == "E1"
    assert data["findings"][0]["risk_level"] == "High"
    assert data["findings"][0]["confidence"] == "Likely (strong indirect evidence)"


def test_export_json_empty_session(tmp_path):
    session = AssessmentSession()
    path = json_export.export_json(session, tmp_path / "session.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["findings"] == []
    assert data["devices"] == []


def test_export_json_includes_schema_version(tmp_path):
    session = AssessmentSession()
    path = json_export.export_json(session, tmp_path / "session.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == json_export.SCHEMA_VERSION
    assert data["app_version"]


def test_export_json_preserves_all_original_keys(tmp_path):
    # Regression: schema_version/app_version must be ADDITIVE -- every
    # pre-existing top-level key a consumer already reads must still be
    # present and correctly typed.
    session = AssessmentSession()
    path = json_export.export_json(session, tmp_path / "session.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("engagement_name", "operator", "devices", "findings", "events",
                "control_checks", "detection_scenarios", "drift_items",
                "limitations", "methods_used", "custody_log"):
        assert key in data


def test_control_check_unknown_serializes_as_null(tmp_path):
    from portwatch.models import ControlCheckResult, RiskLevel
    session = AssessmentSession()
    session.control_checks.append(
        ControlCheckResult("UAC", "cat", "exp", "obs", None, RiskLevel.INFO)
    )
    path = json_export.export_json(session, tmp_path / "session.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["control_checks"][0]["compliant"] is None
