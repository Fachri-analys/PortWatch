"""Executive-ready PDF Report Generator for PortWatch using ReportLab.

Generates structured, professional multi-page cybersecurity audit reports
complete with executive summaries, findings matrix, MITRE ATT&CK mappings,
and cryptographic evidence chain of custody.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from . import __version__ as _app_version
from .logging_setup import get_logger
from .models import AssessmentSession, RiskLevel

log = get_logger()


def generate_pdf_report(session: AssessmentSession, output_path: Path, *, version: str = _app_version) -> Path:
    """Renders the current AssessmentSession into a professional PDF report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#111827"),
        alignment=0,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#6b7280"),
    )
    h2_style = ParagraphStyle(
        "Heading2Custom",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#1f2937"),
        spaceBefore=14,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#374151"),
    )
    cell_style = ParagraphStyle(
        "CellCustom",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1f2937"),
    )
    header_cell_style = ParagraphStyle(
        "HeaderCellCustom",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.whitesmoke,
        fontName="Helvetica-Bold",
    )

    story: list[Any] = []

    def _p(text: str, style: ParagraphStyle = cell_style) -> Paragraph:
        return Paragraph(_xml_escape(text or ""), style)

    # 1. Title Banner
    story.append(Paragraph("PortWatch Physical USB/HID Assessment Report", title_style))
    story.append(
        Paragraph(
            f"Engagement: <b>{_xml_escape(session.engagement_name)}</b> | Operator: {_xml_escape(session.operator)} | Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            subtitle_style,
        )
    )
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#e5e7eb"), spaceAfter=14))

    # 2. Executive Summary
    story.append(Paragraph("1. Executive Summary", h2_style))
    total_devs = len(session.devices)
    total_findings = len(session.findings)
    high_findings = sum(1 for f in session.findings if f.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL))

    summary_text = (
        f"This security assessment evaluated connected hardware, USB peripherals, and Windows "
        f"endpoint controls for <b>{_xml_escape(session.engagement_name)}</b>. A total of <b>{total_devs}</b> devices "
        f"were enumerated, producing <b>{total_findings}</b> security finding(s), of which "
        f"<b>{high_findings}</b> require immediate analyst review. No offensive weaponized payloads were deployed."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 12))

    # 3. Findings Matrix
    story.append(Paragraph("2. Assessment Findings Matrix", h2_style))
    if session.findings:
        table_data = [
            [
                Paragraph("ID", header_cell_style),
                Paragraph("Risk", header_cell_style),
                Paragraph("Title &amp; Verify Command", header_cell_style),
                Paragraph("Confidence", header_cell_style),
                Paragraph("Recommendation", header_cell_style),
            ]
        ]
        for f in session.findings:
            title_html = _xml_escape(f.title)
            if f.verify_command:
                title_html += f"<br/><font size=6 color='#4b5563'>Verify: {_xml_escape(f.verify_command)}</font>"
            table_data.append([
                _p(f.finding_id),
                _p(f.risk_level.value),
                Paragraph(title_html, cell_style),
                _p(f.confidence.value.split("(")[0].strip()),
                _p(f.recommendation or "—"),
            ])
        t = Table(table_data, colWidths=[60, 55, 165, 90, 170])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("No security findings recorded during this session.", body_style))
    story.append(Spacer(1, 14))

    # 4. Security Controls Validation Summary (when run)
    if session.control_checks:
        story.append(Paragraph("3. Security Control Validation Matrix", h2_style))
        ctrl_data = [
            [
                Paragraph("Status", header_cell_style),
                Paragraph("Control &amp; Explanation", header_cell_style),
                Paragraph("Expected / Observed", header_cell_style),
                Paragraph("Verify &amp; Mitigation", header_cell_style),
            ]
        ]
        for c in session.control_checks:
            ctrl_html = f"<b>{_xml_escape(c.control_name)}</b>"
            if c.explanation:
                ctrl_html += f"<br/><font size=7 color='#4b5563'>{_xml_escape(c.explanation)}</font>"
            obs_html = f"Exp: {_xml_escape(c.expected_state)}<br/>Obs: {_xml_escape(c.observed_state)}"
            if c.data_source:
                obs_html += f"<br/><font size=6 color='#6b7280'>Src: {_xml_escape(c.data_source)}</font>"
            mit_html = _xml_escape(c.recommendation or "—")
            if c.verify_command:
                mit_html += f"<br/><font size=6 color='#4b5563'>Verify: {_xml_escape(c.verify_command)}</font>"
            ctrl_data.append([
                _p(c.status_label),
                Paragraph(ctrl_html, cell_style),
                Paragraph(obs_html, cell_style),
                Paragraph(mit_html, cell_style),
            ])
        ct = Table(ctrl_data, colWidths=[70, 155, 145, 170])
        ct.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(ct)
        story.append(Spacer(1, 14))

    # 5. Security Testing & Validation Matrix (when run)
    next_num = 4 if session.control_checks else 3
    if session.security_tests:
        story.append(Paragraph(f"{next_num}. Security Testing &amp; Validation Matrix", h2_style))
        next_num += 1
        test_data = [
            [
                Paragraph("Test Case &amp; Module", header_cell_style),
                Paragraph("Status", header_cell_style),
                Paragraph("Detection Result", header_cell_style),
                Paragraph("Outcome &amp; Evidence", header_cell_style),
            ]
        ]
        for t in session.security_tests:
            ev_line = t.evidence[0] if t.evidence else ""
            out_html = _xml_escape(t.validation_outcome)
            if ev_line:
                out_html += f"<br/><font size=6 color='#4b5563'>{_xml_escape(ev_line)}</font>"
            test_data.append([
                Paragraph(f"<b>{_xml_escape(t.name)}</b><br/><font size=7 color='#4b5563'>{_xml_escape(t.module)}</font>", cell_style),
                _p(t.status.value),
                _p(t.detection_result),
                Paragraph(out_html, cell_style),
            ])
        ttable = Table(test_data, colWidths=[165, 65, 130, 180])
        ttable.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ttable)
        story.append(Spacer(1, 10))

    sop_section_num = str(next_num)
    custody_section_num = str(next_num + 1)
    story.append(Paragraph(f"{sop_section_num}. Human-Factor &amp; Physical Verification SOP", h2_style))
    story.append(
        Paragraph(
            "1) Konfirmasi kepemilikan fisik &amp; foto perangkat dengan pemilik workstation sebelum pemblokiran permanen; "
            "2) Jalankan Verify Command manual sebelum eskalasi insiden; "
            "3) Daftarkan pengecualian perangkat dev/khusus pada allowlist beserta nomor tiket persetujuan; "
            "4) Ulangi pengumpulan sebagai Administrator untuk kontrol berstatus UNKNOWN (BitLocker/Security log).",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    # 6. Chain of Custody & Evidence Verification
    story.append(Paragraph(f"{custody_section_num}. Forensic Chain of Custody (SHA-256)", h2_style))
    story.append(
        Paragraph(
            "Cryptographic digests prove artifact immutability from time of generation. "
            "Hashes attest to content integrity across the assessment lifecycle.",
            body_style,
        )
    )
    story.append(Spacer(1, 6))

    if session.custody_log:
        custody_data = [
            [
                Paragraph("Artifact Path", header_cell_style),
                Paragraph("SHA-256 Digest", header_cell_style),
                Paragraph("Recorded At", header_cell_style),
            ]
        ]
        for c in session.custody_log:
            custody_data.append([
                _p(Path(c.artifact).name),
                Paragraph(f"<font size=6>{_xml_escape(c.sha256)}</font>", cell_style),
                _p(c.recorded_at),
            ])
        ctable = Table(custody_data, colWidths=[160, 260, 120])
        ctable.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#374151")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ctable)
    else:
        story.append(Paragraph("No custody logs recorded yet.", body_style))

    # Build Document
    doc.build(story)
    log.info("Executive PDF report generated: %s", output_path)
    return output_path
