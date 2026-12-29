"""CSV Export.

Purpose
-------
Export each data category of an AssessmentSession to its own CSV file for
spreadsheet review or ingestion into other tooling.

Formula injection mitigation
------------------------------
Spreadsheet applications (Excel, LibreOffice Calc, Google Sheets) treat a
cell value that starts with '=', '+', '-', '@', or certain control
characters as a formula, not literal text. Since finding titles,
descriptions, device names, and event messages can come from untrusted
external sources (a device's own reported friendly name, an event log
message), a value like "=cmd|' /C calc'!A1" would execute when the CSV is
opened in a spreadsheet application, not just display as text. Every cell
written by this module is passed through `_csv_safe()`, which prefixes a
single quote to any value starting with a formula-trigger character before
writing. This sanitization happens ONLY at CSV-write time: it mutates
nothing on the original Finding/USBDevice/etc. objects used for internal
analysis, HTML rendering, or JSON export -- those keep the raw data.

Error handling
--------------
Writing an empty dataset produces a header-only CSV, not an error.
"""
from __future__ import annotations

import csv
from pathlib import Path

from .logging_setup import get_logger
from .models import AssessmentSession

log = get_logger()

# Leading characters that a spreadsheet application may interpret as the
# start of a formula. A leading single quote (') is the standard escape:
# spreadsheet apps display the cell as text starting after the quote.
_FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value) -> str:
    """Returns a CSV-cell-safe string form of value. Only affects what is
    written to the .csv file -- never the original object."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_FORMULA_TRIGGER_CHARS):
        return "'" + text
    return text


def _write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([_csv_safe(h) for h in header])
        for row in rows:
            writer.writerow([_csv_safe(cell) for cell in row])


def export_findings(session: AssessmentSession, output_dir: Path) -> Path:
    path = output_dir / "findings.csv"
    rows = [
        [f.finding_id, f.module, f.title, f.finding_type.value, f.risk_level.value, f.confidence.value,
         f.description, f.assessment_criteria, " | ".join(f.evidence), f.data_source,
         f.recommendation, f.potential_impact, f.validation_status.value,
         ", ".join(f.mitre_techniques), f.timestamp, f.verify_command]
        for f in session.findings
    ]
    _write_csv(path, ["ID", "Module", "Title", "Type", "Risk", "Confidence", "Description",
                       "Assessment Criteria", "Evidence", "Data Source", "Recommendation",
                       "Potential Impact", "Validation Status", "MITRE Techniques", "Timestamp",
                       "Verify Command"], rows)
    return path


def export_devices(session: AssessmentSession, output_dir: Path) -> Path:
    path = output_dir / "devices.csv"
    rows = [
        [d.device_id, d.vendor_id, d.product_id, d.friendly_name, d.manufacturer,
         "HID" if d.is_hid else "USB", d.status, d.has_stable_serial, d.allowlist_match,
         d.driver_service or "", d.registry_path, d.first_connected or "",
         d.last_connected or "", d.verify_command]
        for d in session.devices
    ]
    _write_csv(path, ["Device ID", "VID", "PID", "Friendly Name", "Manufacturer",
                       "Class", "Status", "Has Stable Serial", "Allowlist Match",
                       "Driver Service", "Registry Path", "First Connected",
                       "Last Connected", "Verify Command"], rows)
    return path


def export_events(session: AssessmentSession, output_dir: Path) -> Path:
    path = output_dir / "events.csv"
    rows = [
        [e.time_created, e.log_name, e.event_id, e.source, e.level, e.computer, e.message]
        for e in session.events
    ]
    _write_csv(path, ["Time", "Log", "Event ID", "Source", "Level", "Computer", "Message"], rows)
    return path


def export_control_checks(session: AssessmentSession, output_dir: Path) -> Path:
    path = output_dir / "control_checks.csv"
    rows = [
        [c.control_name, c.category, c.expected_state, c.observed_state,
         c.status_label, c.risk_level.value, c.recommendation,
         c.data_source, c.explanation, c.verify_command]
        for c in session.control_checks
    ]
    _write_csv(path, ["Control", "Category", "Expected", "Observed", "Status",
                       "Risk", "Recommendation", "Data Source", "Explanation",
                       "Verify Command"], rows)
    return path


def export_security_tests(session: AssessmentSession, output_dir: Path) -> Path:
    path = output_dir / "security_tests.csv"
    rows = [
        [
            t.test_id, t.name, t.module, t.category, t.status.value,
            t.detection_result, t.validation_outcome, " | ".join(t.evidence),
            t.findings_count, ", ".join(t.finding_ids),
            t.authorized, t.authorized_by, t.executed_at, t.duration_ms, t.error_detail,
        ]
        for t in session.security_tests
    ]
    _write_csv(
        path,
        [
            "Test ID", "Name", "Module", "Category", "Status",
            "Detection Result", "Validation Outcome", "Evidence",
            "Findings Count", "Finding IDs", "Authorized",
            "Authorized By", "Executed At", "Duration (ms)", "Error Detail",
        ],
        rows,
    )
    return path


def export_all(session: AssessmentSession, output_dir: Path) -> list[Path]:
    paths = [
        export_findings(session, output_dir),
        export_devices(session, output_dir),
        export_events(session, output_dir),
        export_control_checks(session, output_dir),
        export_security_tests(session, output_dir),
    ]
    log.info("CSV export: %d file(s) written to %s", len(paths), output_dir)
    return paths
