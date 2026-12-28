"""Phase 5 Unit Tests — Digital Forensics, PDF Reporting & Integrity.

Covers:
  - custody.hash_evidence_item for memory and audit log string hashing
  - generate_pdf_report using ReportLab: structure, executive summary, findings, custody
  - PortWatchService.generate_all_reports() with PDF inclusion and manifest integrity
"""
from __future__ import annotations

from pathlib import Path

import pytest

from portwatch.custody import hash_evidence_item, verify_all
from portwatch.models import (
    ConfidenceLevel,
    ControlCheckResult,
    ControlStatus,
    Finding,
    FindingType,
    RiskLevel,
    USBDevice,
)
from portwatch.pdf_report import generate_pdf_report
from portwatch.service import PortWatchService


def test_hash_evidence_item():
    raw_str = "Evidence Log: USB VID_046D PID_C52B observed at 2026-11-08"
    hash1 = hash_evidence_item(raw_str)
    hash2 = hash_evidence_item(raw_str.encode("utf-8"))
    assert hash1 == hash2
    assert len(hash1) == 64
    assert hash1 != hash_evidence_item("Tampered Evidence")


def test_pdf_report_generation(tmp_path: Path):
    svc = PortWatchService(use_mock=True, engagement_name="Forensic & PDF Test <Audit>")
    svc.run_usb_recon(use_mock=True)
    svc.run_hid_assessment()
    svc.session.control_checks.append(
        ControlCheckResult(
            control_name="USB Storage & Policy",
            category="Removable Storage",
            expected_state="Start = 4",
            observed_state="Start = 3",
            compliant=False,
            risk_level=RiskLevel.MEDIUM,
            status=ControlStatus.FAIL,
            data_source=r"HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR",
            verify_command=r'reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start && echo done',
            explanation="Kontrol & proteksi USB.",
        )
    )

    pdf_out = tmp_path / "executive_report.pdf"
    res_path = generate_pdf_report(svc.session, pdf_out)

    assert res_path.exists()
    assert res_path.stat().st_size > 1000
    # PDF magic header
    header = res_path.read_bytes()[:4]
    assert header == b"%PDF"


def test_service_generate_all_reports_includes_pdf(tmp_path: Path):
    svc = PortWatchService(use_mock=True, engagement_name="Full Reports Test")
    svc.output_dir = tmp_path / "out"
    svc.run_usb_recon(use_mock=True)
    svc.run_hid_assessment()

    paths = svc.generate_all_reports()
    assert "pdf_report" in paths
    assert paths["pdf_report"] != ""
    assert Path(paths["pdf_report"]).exists()
    assert Path(paths["manifest"]).exists()

    # Verify all artifacts in manifest pass integrity check
    integrity = svc.verify_integrity()
    assert len(integrity) >= 4
    assert all(item["ok"] for item in integrity)
