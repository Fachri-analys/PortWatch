from portwatch import report
from portwatch.models import AssessmentSession, ConfidenceLevel, Finding, RiskLevel


def test_report_generated_and_escapes_html(tmp_path):
    session = AssessmentSession(engagement_name="Test <Engagement>", operator="Tester")
    session.findings.append(
        Finding(
            module="test",
            title="<script>alert(1)</script>",
            description="desc",
            risk_level=RiskLevel.HIGH,
            confidence=ConfidenceLevel.LIKELY,
            evidence=["ev1"],
        )
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content
    assert "Test &lt;Engagement&gt;" in content


def test_empty_session_report_has_placeholders(tmp_path):
    session = AssessmentSession()
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "No findings were recorded" in content
    assert "No USB/HID devices were recorded" in content


# --- Regression: tri-state control status never collapses Unknown into Non-compliant

def test_unknown_control_rendered_as_unknown_not_non_compliant(tmp_path):
    from portwatch.models import ControlCheckResult, RiskLevel
    session = AssessmentSession()
    session.control_checks.append(
        ControlCheckResult("UAC", "Access Control", "EnableLUA=1",
                            "Unknown -- access denied", None, RiskLevel.INFO)
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    idx = content.find("UAC")
    snippet = content[idx:idx + 300]
    assert "Unknown" in snippet
    # must not render the word "Non-compliant" for this Unknown row
    assert "Non-compliant" not in snippet


def test_executive_summary_separates_unknown_from_non_compliant(tmp_path):
    from portwatch.models import ControlCheckResult, RiskLevel
    session = AssessmentSession()
    session.control_checks = [
        ControlCheckResult("A", "cat", "exp", "obs", True, RiskLevel.INFO),
        ControlCheckResult("B", "cat", "exp", "obs", False, RiskLevel.HIGH),
        ControlCheckResult("C", "cat", "exp", "obs", None, RiskLevel.INFO),
    ]
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "1 compliant" in content
    assert "1 non-compliant" in content
    assert "1 unknown" in content


# --- Regression: pending detection scenarios never silently counted ---------

def test_pending_scenario_shown_as_pending_not_detection_outcome(tmp_path):
    from portwatch.models import DetectionScenario, VerificationStatus
    session = AssessmentSession()
    session.detection_scenarios.append(
        DetectionScenario(name="Drop test", description="d", expected_detection=True,
                           actual_detection=False, verification_status=VerificationStatus.PENDING)
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "Pending verification" in content
    assert "No verified scenarios yet" in content


def test_metrics_limitation_note_present_when_scenarios_exist(tmp_path):
    from portwatch.models import DetectionScenario, VerificationStatus
    session = AssessmentSession()
    session.detection_scenarios.append(
        DetectionScenario(name="s", description="d", expected_detection=True,
                           actual_detection=True, verification_status=VerificationStatus.VERIFIED_DETECTED)
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "Limitation" in content
    assert "does not generalize" in content


# --- Regression: Event Log access failure surfaced distinctly from "no events"

def test_event_access_issue_rendered_distinctly_from_empty_events(tmp_path):
    session = AssessmentSession()
    session.event_access_issues.append("Cannot open event log 'Security' (likely access denied).")
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "could NOT be completed" in content
    assert "access denied" in content


def test_custody_disclaimer_present(tmp_path):
    session = AssessmentSession()
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "does not prove" in content


def test_detection_scenario_control_references_rendered_and_escaped(tmp_path):
    from portwatch.models import DetectionScenario, VerificationStatus
    session = AssessmentSession()
    session.detection_scenarios.append(
        DetectionScenario(
            name="s", description="d", expected_detection=True, actual_detection=True,
            verification_status=VerificationStatus.VERIFIED_DETECTED,
            control_references=["NIST SP 800-53 Rev.5 PE-3", "<script>alert(1)</script>"],
        )
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    assert "NIST SP 800-53 Rev.5 PE-3" in content
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content


def test_device_table_shows_stable_serial_column(tmp_path):
    from portwatch.models import USBDevice
    session = AssessmentSession()
    session.devices.append(
        USBDevice(device_id="USB\\X", vendor_id="1234", product_id="5678",
                  friendly_name="Test <b>Device</b>", manufacturer="Mfg",
                  serial_number="7&aaa&0&1", has_stable_serial=False,
                  device_class="x", first_connected=None, last_connected=None)
    )
    out = tmp_path / "report.html"
    path = report.generate_html_report(session, out)
    content = path.read_text(encoding="utf-8")
    # HTML must still be escaped even in the new column's row
    assert "<b>Device</b>" not in content
    assert "&lt;b&gt;Device&lt;/b&gt;" in content
    assert "generated/placeholder" in content
