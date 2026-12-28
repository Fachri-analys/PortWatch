import csv

from portwatch import csv_export
from portwatch.models import AssessmentSession, ConfidenceLevel, Finding, RiskLevel


def test_export_all_creates_files(tmp_path):
    session = AssessmentSession()
    session.findings.append(
        Finding(module="m", title="t", description="d", risk_level=RiskLevel.LOW,
                confidence=ConfidenceLevel.POSSIBLE)
    )
    paths = csv_export.export_all(session, tmp_path)
    assert len(paths) == 4
    for p in paths:
        assert p.exists()


def test_findings_csv_header_and_row(tmp_path):
    session = AssessmentSession()
    session.findings.append(
        Finding(module="m", title="My Title", description="d", risk_level=RiskLevel.LOW,
                confidence=ConfidenceLevel.POSSIBLE)
    )
    path = csv_export.export_findings(session, tmp_path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0][0] == "ID"
    assert rows[0][2] == "Title"
    assert rows[1][2] == "My Title"


def test_empty_session_header_only(tmp_path):
    session = AssessmentSession()
    path = csv_export.export_devices(session, tmp_path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert len(rows) == 1  # header only


# --- Regression: CSV formula injection mitigation --------------------------

def test_csv_safe_escapes_formula_trigger_chars():
    assert csv_export._csv_safe("=cmd|'/C calc'!A1") == "'=cmd|'/C calc'!A1"
    assert csv_export._csv_safe("+1+1") == "'+1+1"
    assert csv_export._csv_safe("-2+3") == "'-2+3"
    assert csv_export._csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert csv_export._csv_safe("\tdata") == "'\tdata"


def test_csv_safe_leaves_normal_text_unchanged():
    assert csv_export._csv_safe("Normal finding title") == "Normal finding title"
    assert csv_export._csv_safe("Device-123") == "Device-123"


def test_csv_safe_handles_none():
    assert csv_export._csv_safe(None) == ""


def test_malicious_finding_title_sanitized_in_exported_csv(tmp_path):
    session = AssessmentSession()
    session.findings.append(
        Finding(module="m", title="=cmd|'/C calc.exe'!A1", description="d",
                risk_level=RiskLevel.LOW, confidence=ConfidenceLevel.POSSIBLE)
    )
    path = csv_export.export_findings(session, tmp_path)
    raw_text = path.read_text(encoding="utf-8")
    # The raw cell on disk must be quote-prefixed so spreadsheet apps treat
    # it as text, not a formula.
    assert "\"'=cmd" in raw_text or "'=cmd" in raw_text
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[1][2].startswith("'")  # Title column


def test_formula_sanitization_does_not_mutate_original_finding(tmp_path):
    # Regression: sanitization must happen only at CSV-write time, never on
    # the original Finding object used for HTML/JSON output.
    session = AssessmentSession()
    finding = Finding(module="m", title="=HYPERLINK(\"http://evil\")", description="d",
                       risk_level=RiskLevel.LOW, confidence=ConfidenceLevel.POSSIBLE)
    session.findings.append(finding)
    csv_export.export_findings(session, tmp_path)
    assert finding.title == "=HYPERLINK(\"http://evil\")"  # unchanged


def test_device_fields_also_sanitized(tmp_path):
    from portwatch.models import USBDevice
    session = AssessmentSession()
    session.devices.append(
        USBDevice(device_id="USB\\X", vendor_id="046D", product_id="C52B",
                  friendly_name="=2+2", manufacturer="@evil", serial_number="S1",
                  has_stable_serial=True, device_class="x", first_connected=None, last_connected=None)
    )
    path = csv_export.export_devices(session, tmp_path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[1][3].startswith("'")  # Friendly Name column
    assert rows[1][4].startswith("'")  # Manufacturer column


def test_findings_csv_includes_new_audit_fields(tmp_path):
    from portwatch.models import FindingType, ValidationStatus
    session = AssessmentSession()
    session.findings.append(
        Finding(module="m", title="t", description="d", risk_level=RiskLevel.LOW,
                confidence=ConfidenceLevel.POSSIBLE, finding_type=FindingType.INDICATOR,
                assessment_criteria="X == Y", data_source="Registry: HKLM\\...",
                potential_impact="Low", validation_status=ValidationStatus.ANALYST_REVIEWED,
                verify_command='reg query "HKLM\\..."')
    )
    path = csv_export.export_findings(session, tmp_path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    header = rows[0]
    for col in ("ID", "Type", "Assessment Criteria", "Data Source", "Potential Impact", "Validation Status", "Verify Command"):
        assert col in header
    row = dict(zip(header, rows[1]))
    assert row["ID"].startswith("F-")
    assert row["Type"] == FindingType.INDICATOR.value
    assert row["Assessment Criteria"] == "X == Y"
    assert row["Validation Status"] == ValidationStatus.ANALYST_REVIEWED.value
    assert row["Verify Command"] == 'reg query "HKLM\\..."'


def test_control_checks_csv_uses_tri_state_status_label(tmp_path):
    from portwatch.models import ControlCheckResult, RiskLevel as RL
    session = AssessmentSession()
    session.control_checks.append(
        ControlCheckResult("UAC", "cat", "exp", "obs", None, RL.INFO,
                           data_source="HKLM\\...", explanation="UAC prompt", verify_command="reg query ...")
    )
    path = csv_export.export_control_checks(session, tmp_path)
    with path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0][4] == "Status"
    assert rows[1][4] == "Unknown"
    row = dict(zip(rows[0], rows[1]))
    assert row["Data Source"] == "HKLM\\..."
    assert row["Explanation"] == "UAC prompt"
    assert row["Verify Command"] == "reg query ..."
