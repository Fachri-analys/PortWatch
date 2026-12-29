"""HTML Report Generation.

Purpose
-------
Render an AssessmentSession into a single, self-contained HTML file:
no external CSS/JS/fonts/images, openable offline in any browser.

Design requirements honored here
---------------------------------
- Executive summary, system info, methodology, findings, evidence, risk
  levels, recommendations, and a stated limitations section.
- Internal CSS only; HTML-escaping on every piece of dynamic/user data to
  prevent stored-XSS when the report is later viewed.
- No fabricated findings or risk scores: the report renders exactly what
  is in the AssessmentSession, nothing more.
"""
from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

from . import __version__ as _app_version
from .mitre_mapping import auto_map_findings
from .models import AssessmentSession, RiskLevel

RISK_COLORS = {
    RiskLevel.INFO: "#64748b",
    RiskLevel.LOW: "#475569",
    RiskLevel.MEDIUM: "#d97706",
    RiskLevel.HIGH: "#dc2626",
    RiskLevel.CRITICAL: "#991b1b",
}


def _esc(value) -> str:
    return html.escape(str(value)) if value is not None else ""


def _risk_badge(risk: RiskLevel) -> str:
    color = RISK_COLORS.get(risk, "#4b5563")
    return f'<span class="badge" style="background:{color}">{_esc(risk.value)}</span>'


def _render_findings_table(session: AssessmentSession) -> str:
    if not session.findings:
        return "<p class='muted'>No findings were recorded for this assessment.</p>"
    vuln_note = (
        "<p class='muted'><strong>Note:</strong> PortWatch does not perform exploitation or automated "
        "vulnerability verification. Every finding below is a Configuration Finding (an observed setting "
        "differing from an expected baseline) or an Indicator (a heuristic signal requiring analyst "
        "judgement) -- see the Type column -- never a Verified Vulnerability.</p>"
    )
    rows = []
    for f in session.findings:
        evidence_html = "<br>".join(_esc(e) for e in f.evidence) or "<span class='muted'>None recorded</span>"
        if getattr(f, "verify_command", ""):
            evidence_html += f"<br><strong>Verify Cmd:</strong> <code>{_esc(f.verify_command)}</code>"
        mitre_html = ", ".join(_esc(m) for m in f.mitre_techniques) or "<span class='muted'>—</span>"
        rows.append(
            f"<tr>"
            f"<td><code>{_esc(f.finding_id)}</code></td>"
            f"<td>{_risk_badge(f.risk_level)}</td>"
            f"<td>{_esc(f.title)}</td>"
            f"<td>{_esc(f.finding_type.value)}</td>"
            f"<td>{_esc(f.description)}</td>"
            f"<td>{_esc(f.assessment_criteria) or '—'}</td>"
            f"<td>{_esc(f.confidence.value)}</td>"
            f"<td>{evidence_html}</td>"
            f"<td>{_esc(f.data_source) or '—'}</td>"
            f"<td>{_esc(f.timestamp)}</td>"
            f"<td>{mitre_html}</td>"
            f"<td>{_esc(f.potential_impact) or '—'}</td>"
            f"<td>{_esc(f.recommendation)}</td>"
            f"<td>{_esc(f.validation_status.value)}</td>"
            f"</tr>"
        )
    return vuln_note + (
        "<table><thead><tr><th>ID</th><th>Risk</th><th>Finding</th><th>Type</th><th>Description</th>"
        "<th>Assessment Criteria</th><th>Confidence</th><th>Evidence</th><th>Data Source</th>"
        "<th>Observed At</th><th>MITRE ATT&amp;CK</th><th>Potential Impact</th><th>Recommendation</th>"
        "<th>Validation Status</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _render_devices_table(session: AssessmentSession) -> str:
    if not session.devices:
        return "<p class='muted'>No USB/HID devices were recorded.</p>"
    rows = []
    for d in session.devices:
        allow = {True: "Match", False: "No match", None: "No allowlist configured"}[d.allowlist_match]
        seen = []
        if d.first_connected:
            seen.append(f"1st: {_esc(d.first_connected)}")
        if d.last_connected:
            seen.append(f"Mod: {_esc(d.last_connected)}")
        seen_html = "<br>".join(seen) or "—"
        rows.append(
            f"<tr><td>{_esc(d.friendly_name or '(unnamed)')}</td><td>{_esc(d.vendor_id)}</td>"
            f"<td>{_esc(d.product_id)}</td><td>{_esc(d.manufacturer)}</td>"
            f"<td>{'HID' if d.is_hid else 'USB'} / {_esc(d.driver_service or '—')}</td><td>{_esc(d.status)}</td>"
            f"<td>{'Yes' if d.has_stable_serial else 'No (generated/placeholder ID)'}</td>"
            f"<td>{seen_html}</td><td><code>{_esc(d.device_id)}</code></td><td>{_esc(allow)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Name</th><th>VID</th><th>PID</th><th>Manufacturer</th>"
        "<th>Class / Service</th><th>Status</th><th>Stable Serial</th><th>Timestamps</th><th>Instance ID</th><th>Allowlist</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_controls_table(session: AssessmentSession) -> str:
    if not session.control_checks:
        return "<p class='muted'>No security control checks were recorded.</p>"
    rows = []
    for c in session.control_checks:
        status = c.status_label  # tri-state: Compliant / Non-compliant / Unknown -- never collapses a failed query into "Non-compliant"
        expl = f"<div class='muted' style='font-size:11px;margin-top:4px;'>{_esc(c.explanation)}</div>" if getattr(c, "explanation", "") else ""
        proof = f"<br><code>{_esc(c.verify_command)}</code>" if getattr(c, "verify_command", "") else ""
        obs_html = f"{_esc(c.observed_state)}{proof}"
        rows.append(
            f"<tr><td><strong>{_esc(c.control_name)}</strong>{expl}</td><td>{_esc(c.category)}</td>"
            f"<td>{_esc(c.expected_state)}</td><td>{obs_html}</td>"
            f"<td>{_esc(status)}</td><td>{_risk_badge(c.risk_level)}</td>"
            f"<td>{_esc(c.recommendation) or '—'}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Control &amp; Explanation</th><th>Category</th><th>Expected</th>"
        "<th>Observed &amp; Manual Verify Cmd</th><th>Status</th><th>Risk</th><th>Mitigation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_events_table(session: AssessmentSession) -> str:
    access_note = _render_event_access_issues(session)
    if not session.events:
        return access_note + "<p class='muted'>No event log records were included in this report.</p>"
    rows = []
    for e in session.events[:200]:  # cap for readability; full data remains in CSV export
        rows.append(
            f"<tr><td>{_esc(e.time_created)}</td><td>{_esc(e.log_name)}</td>"
            f"<td>{_esc(e.event_id)}</td><td>{_esc(e.source)}</td><td>{_esc(e.level)}</td>"
            f"<td>{_esc(e.message[:300])}</td></tr>"
        )
    note = ""
    if len(session.events) > 200:
        note = f"<p class='muted'>Showing first 200 of {len(session.events)} events; see CSV export for the full set.</p>"
    return (
        access_note + note + "<table><thead><tr><th>Time</th><th>Log</th><th>Event ID</th><th>Source</th>"
        "<th>Level</th><th>Message</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_security_testing_matrix(session: AssessmentSession) -> str:
    from .security_testing import compute_test_matrix

    if not session.security_tests:
        return "<p class='muted'>No real security validation tests were executed in this session.</p>"

    m = compute_test_matrix(session.security_tests)
    status_colors = {
        "PASS": "#16a34a",
        "FAIL": "#dc2626",
        "ERROR": "#991b1b",
        "NOT TESTED": "#6b7280",
    }
    rows = []
    for t in session.security_tests:
        st = t.status.value
        color = status_colors.get(st, "#6b7280")
        ev_text = "; ".join(t.evidence[:3]) if t.evidence else "—"
        refs_text = ", ".join(t.control_references) if t.control_references else "—"
        rows.append(
            f"<tr><td><strong>{_esc(t.name)}</strong><br><span class='muted'>{_esc(t.module)} &middot; {_esc(refs_text)}</span></td>"
            f"<td><span class='badge' style='background:{color}'>{_esc(st)}</span></td>"
            f"<td>{_esc(t.detection_result)}</td>"
            f"<td>{_esc(t.validation_outcome)}</td>"
            f"<td>{_esc(ev_text)}</td>"
            f"<td>{_esc(t.authorized_by or '—')}<br><span class='muted'>{_esc(t.executed_at or '—')}</span></td></tr>"
        )

    summary_grid = (
        f"<div class='metrics-grid'>"
        f"<div class='metric'><span>Coverage</span><strong>{m['coverage_pct']}%</strong></div>"
        f"<div class='metric'><span>PASS</span><strong>{m['pass_count']}</strong></div>"
        f"<div class='metric'><span>FAIL</span><strong>{m['fail_count']}</strong></div>"
        f"<div class='metric'><span>NOT TESTED</span><strong>{m['not_tested_count']}</strong></div>"
        f"<div class='metric'><span>ERROR</span><strong>{m['error_count']}</strong></div>"
        f"</div>"
    )
    return (
        "<table><thead><tr><th>Test Case &amp; Controls</th><th>Status</th><th>Detection Result</th>"
        "<th>Validation Outcome</th><th>Collected Evidence &amp; Manual Verify</th><th>Authorized / Time</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>{summary_grid}"
    )


def _render_detection_metrics(session: AssessmentSession) -> str:
    from .detection_evaluation import evaluate
    from .models import VerificationStatus

    if not session.detection_scenarios:
        return "<p class='muted'>No detection scenarios were recorded.</p>"
    m = evaluate(session.detection_scenarios)

    status_labels = {
        VerificationStatus.PENDING: "Pending verification",
        VerificationStatus.VERIFIED_DETECTED: "Verified: Detected",
        VerificationStatus.VERIFIED_NOT_DETECTED: "Verified: Not detected",
    }
    rows = "".join(
        f"<tr><td>{_esc(s.name)}</td><td>{_esc(s.description)}</td>"
        f"<td>{'Yes' if s.expected_detection else 'No'}</td>"
        f"<td>{_esc(status_labels.get(s.verification_status, s.verification_status.value))}</td>"
        f"<td>{_esc(s.evidence) or '—'}</td>"
        f"<td>{'<br>'.join(_esc(c) for c in s.control_references) or '—'}</td></tr>"
        for s in session.detection_scenarios
    )

    limitation_note = (
        "<p class='muted'><strong>Limitation:</strong> metrics below are computed from "
        f"<strong>{m.verified_total}</strong> verified scenario(s) only; "
        f"<strong>{m.excluded_pending}</strong> scenario(s) are still Pending verification and are excluded "
        "entirely -- their outcome is not assumed either way. A small or non-representative scenario set "
        "does not generalize to an overall claim about detection effectiveness; these figures describe only "
        "the scenarios actually run and verified in this engagement.</p>"
    )

    metrics_html = (
        f"""
    <div class="metrics-grid">
      <div class="metric"><span>True Positive</span><strong>{m.true_positive}</strong></div>
      <div class="metric"><span>True Negative</span><strong>{m.true_negative}</strong></div>
      <div class="metric"><span>False Positive</span><strong>{m.false_positive}</strong></div>
      <div class="metric"><span>False Negative</span><strong>{m.false_negative}</strong></div>
      <div class="metric"><span>Precision</span><strong>{m.precision if m.precision is not None else "n/a"}</strong></div>
      <div class="metric"><span>Recall</span><strong>{m.recall if m.recall is not None else "n/a"}</strong></div>
      <div class="metric"><span>Accuracy</span><strong>{m.accuracy if m.accuracy is not None else "n/a"}</strong></div>
      <div class="metric"><span>F1 Score</span><strong>{m.f1_score if m.f1_score is not None else "n/a"}</strong></div>
    </div>
    """
        if m.verified_total > 0
        else "<p class='muted'>No verified scenarios yet -- no metrics can be computed.</p>"
    )

    return (
        f"<table><thead><tr><th>Scenario</th><th>Description</th><th>Expected Detection</th>"
        f"<th>Verification Status</th><th>Evidence</th><th>Control References</th></tr></thead><tbody>{rows}</tbody></table>"
        + limitation_note + metrics_html
    )


def _render_drift_table(session: AssessmentSession) -> str:
    if not session.drift_items:
        return "<p class='muted'>No baseline comparison was performed, or no drift was detected.</p>"
    rows = []
    for d in session.drift_items:
        rows.append(
            f"<tr><td>{_risk_badge(d.risk_level)}</td><td>{_esc(d.category)}</td>"
            f"<td>{_esc(d.change_type)}</td><td>{_esc(d.identifier)}</td>"
            f"<td>{_esc(d.old_value) or '—'}</td><td>{_esc(d.new_value) or '—'}</td>"
            f"<td>{_esc(d.observed_at)}</td><td>{_esc(d.data_source)}</td>"
            f"<td>{_esc(d.detail)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Risk</th><th>Category</th><th>Change</th>"
        "<th>Identifier</th><th>Previous Value</th><th>Current Value</th>"
        "<th>Observed At</th><th>Data Source</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_custody_table(session: AssessmentSession) -> str:
    disclaimer = (
        "<p class='muted'>Each hash proves the listed file's content matched this digest at the time it "
        "was recorded -- it does not prove who produced the file or that the underlying assessment data "
        "is accurate.</p>"
    )
    if not session.custody_log:
        return disclaimer + "<p class='muted'>No artifact hashes recorded yet for this session.</p>"
    rows = "".join(
        f"<tr><td>{_esc(e.artifact)}</td><td><code>{_esc(e.sha256)}</code></td>"
        f"<td>{_esc(e.recorded_at)}</td><td>{_esc(e.app_version) or '—'}</td></tr>"
        for e in session.custody_log
    )
    return disclaimer + (
        "<table><thead><tr><th>Artifact</th><th>SHA-256</th><th>Recorded At</th><th>App Version</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _render_event_access_issues(session: AssessmentSession) -> str:
    if not session.event_access_issues:
        return ""
    items = "".join(f"<li>{_esc(issue)}</li>" for issue in session.event_access_issues)
    return (
        "<p class='muted'><strong>Note:</strong> one or more Event Log queries could NOT be completed "
        "(distinct from a query that completed and simply found no matching events):</p>"
        f"<ul>{items}</ul>"
    )


def _render_mitre_threat_intel(session: AssessmentSession) -> str:
    mappings = auto_map_findings(session.findings)
    if not mappings:
        return "<p class='muted'>No MITRE ATT&CK techniques were associated with recorded findings.</p>"
    rows = []
    for m in mappings:
        rows.append(
            f"<tr><td><code>{_esc(m['technique_id'])}</code></td>"
            f"<td><strong>{_esc(m['technique_name'])}</strong></td>"
            f"<td><span class='badge' style='background:#4f46e5'>{_esc(m['tactic'])}</span></td>"
            f"<td><code>{_esc(m['finding_id'])}</code> - {_esc(m['finding_title'])}</td>"
            f"<td>{_esc(m['detection_guidance'])}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Technique ID</th><th>Technique Name</th><th>Tactic</th>"
        "<th>Associated Finding</th><th>Detection Guidance</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_correlation_table(session: AssessmentSession) -> str:
    if not session.correlation_results:
        return "<p class='muted'>No cross-source correlation was performed, or no findings were eligible for it.</p>"
    rows = []
    for r in session.correlation_results:
        if not r.attempted:
            status = "Could Not Be Correlated"
        elif r.corroborated:
            status = "Corroborated"
        else:
            status = "Attempted, No Match"
        rows.append(
            f"<tr><td><code>{_esc(r.finding_id)}</code></td><td>{_esc(status)}</td>"
            f"<td>{', '.join(_esc(e) for e in r.matched_event_ids) or '—'}</td><td>{_esc(r.note)}</td></tr>"
        )
    return (
        "<p class='muted'>Corroboration can only raise a finding's confidence by one step; the absence of "
        "a corroborating event is never treated as evidence the finding is false.</p>"
        "<table><thead><tr><th>Finding ID</th><th>Status</th><th>Matched Event ID(s)</th>"
        "<th>Note</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _executive_summary(session: AssessmentSession) -> str:
    risk_counts: dict[str, int] = {}
    for f in session.findings:
        risk_counts[f.risk_level.value] = risk_counts.get(f.risk_level.value, 0) + 1

    compliant = sum(1 for c in session.control_checks if c.compliant is True)
    non_compliant = sum(1 for c in session.control_checks if c.compliant is False)
    unknown = sum(1 for c in session.control_checks if c.compliant is None)

    if session.control_checks:
        controls_bit = f"{compliant} compliant / {non_compliant} non-compliant / {unknown} unknown of {len(session.control_checks)} security control(s)"
    else:
        controls_bit = "no security controls checked"

    summary_bits = [
        f"{len(session.devices)} USB/HID device(s) reviewed",
        f"{len(session.findings)} finding(s) recorded",
        controls_bit,
        f"{len(session.events)} event log record(s) included" if session.events else "no event log data included",
    ]
    risk_line = ", ".join(f"{v} {k}" for k, v in risk_counts.items()) or "no findings"
    unknown_note = (
        f"<p class='muted'>{unknown} control(s) returned Unknown (query failed, access denied, or data "
        "unavailable) -- these are explicitly NOT counted as non-compliant.</p>"
        if unknown else ""
    )
    return (
        f"<p>This assessment covered: {', '.join(summary_bits)}.</p>"
        f"<p>Finding breakdown by risk level: {_esc(risk_line)}.</p>"
        + unknown_note
    )


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PortWatch Assessment Report — {engagement}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif;
    margin: 0; padding: 0; background: #f4f5f7; color: #1f2430; line-height: 1.5;
  }}
  header {{ background: #111827; color: #fff; padding: 28px 40px; }}
  header h1 {{ margin: 0 0 4px 0; font-size: 22px; }}
  header p {{ margin: 0; color: #9ca3af; font-size: 13px; }}
  main {{ max-width: 1100px; margin: 0 auto; padding: 24px 40px 60px; }}
  section {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 20px 24px; margin-bottom: 20px; }}
  h2 {{ font-size: 16px; text-transform: uppercase; letter-spacing: .04em; color: #374151; margin-top: 0; border-bottom: 1px solid #e5e7eb; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #eef0f3; vertical-align: top; }}
  th {{ background: #f9fafb; font-weight: 600; color: #4b5563; }}
  tr:hover td {{ background: #fafbfc; }}
  .badge {{ color: #fff; padding: 2px 10px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap; }}
  .muted {{ color: #6b7280; font-size: 13px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(220px,1fr)); gap: 10px; font-size: 13px; }}
  .meta-grid div {{ background: #f9fafb; border: 1px solid #eef0f3; border-radius: 6px; padding: 8px 12px; }}
  .meta-grid span {{ display: block; color: #6b7280; font-size: 11px; text-transform: uppercase; }}
  .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap: 10px; margin-top: 14px; }}
  .metric {{ background: #f9fafb; border: 1px solid #eef0f3; border-radius: 6px; padding: 10px 14px; text-align: center; }}
  .metric span {{ display: block; color: #6b7280; font-size: 11px; text-transform: uppercase; }}
  .metric strong {{ font-size: 18px; }}
  footer {{ text-align: center; color: #9ca3af; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<header>
  <h1>PortWatch Assessment Report</h1>
  <p>{engagement} &middot; Generated {generated_at} &middot; Operator: {operator}{auth_suffix}</p>
</header>
<main>
  <section>
    <h2>Executive Summary</h2>
    {executive_summary}
  </section>

  <section>
    <h2>Baseline Drift Detection</h2>
    {drift_table}
  </section>

  <section>
    <h2>System Information</h2>
    <div class="meta-grid">{system_info_html}</div>
  </section>

  <section>
    <h2>Assessment Methods Used</h2>
    {methods_html}
  </section>

  <section>
    <h2>Findings</h2>
    {findings_table}
  </section>

  <section>
    <h2>MITRE ATT&amp;CK Threat Intelligence Mapping</h2>
    {mitre_table}
  </section>

  <section>
    <h2>Cross-Source Correlation</h2>
    {correlation_table}
  </section>

  <section>
    <h2>USB / HID Devices Reviewed</h2>
    {devices_table}
  </section>

  <section>
    <h2>Security Control Validation</h2>
    {controls_table}
  </section>

  <section>
    <h2>Security Testing &amp; Validation Matrix</h2>
    {security_testing_matrix}
  </section>

  <section>
    <h2>Detection Evaluation</h2>
    {detection_metrics}
  </section>

  <section>
    <h2>Event Investigation Timeline</h2>
    {events_table}
  </section>

  <section>
    <h2>Limitations of This Analysis</h2>
    {limitations_html}
  </section>

  <section>
    <h2>SOP Verifikasi Manusia &amp; Penanganan Fisik (Pusat Siber)</h2>
    <ul>
      <li><strong>Konfirmasi Kepemilikan Fisik:</strong> Sebelum mencabut atau menonaktifkan perangkat mencurigakan, cocokkan <code>VID:PID</code>, serial number, serta foto fisik perangkat dengan pengguna workstation untuk mencegah salah blokir pada perangkat kerja/riset sah (mis. mikrokontroler dev-board).</li>
      <li><strong>Pembuktian Teknis Manual:</strong> Jalankan perintah <code>Verify Command</code> pada temuan dan kontrol sebelum eskalasi insiden guna menyingkirkan bias otomasi.</li>
      <li><strong>Tata Kelola Allowlist:</strong> Catat pemilik, alasan bisnis, dan nomor tiket persetujuan pada <code>authorization_reference</code> atau aturan <code>usb_allowlist</code> agar pengguna tidak mencari celah bypass kebijakan.</li>
      <li><strong>Penanganan Status UNKNOWN:</strong> Jalankan pengumpulan ulang sebagai <strong>Administrator</strong> apabila BitLocker atau log <code>Security</code> berstatus akses ditolak.</li>
    </ul>
  </section>

  <section>
    <h2>Chain of Custody</h2>
    {custody_table}
  </section>
</main>
<footer>Generated by PortWatch {version} — read-only assessment data only. No action was taken on this system beyond what is documented above.</footer>
</body>
</html>
"""


def generate_html_report(session: AssessmentSession, output_path: Path, *, version: str = _app_version) -> Path:
    system_info_html = "".join(
        f"<div><span>{_esc(k)}</span>{_esc(v)}</div>" for k, v in session.system_info.items()
    ) or "<div class='muted'>No system information recorded.</div>"

    methods_html = (
        "<ul>" + "".join(f"<li>{_esc(m)}</li>" for m in session.methods_used) + "</ul>"
        if session.methods_used else "<p class='muted'>No methods recorded.</p>"
    )

    limitations_html = (
        "<ul>" + "".join(f"<li>{_esc(lim)}</li>" for lim in session.limitations) + "</ul>"
        if session.limitations else "<p class='muted'>No limitations were recorded for this run.</p>"
    )

    auth_suffix = f" &middot; Authorization Ref: {_esc(session.authorization_reference)}" if session.authorization_reference else ""

    html_out = HTML_TEMPLATE.format(
        engagement=_esc(session.engagement_name),
        generated_at=_esc(datetime.now().isoformat(timespec="seconds")),
        operator=_esc(session.operator),
        auth_suffix=auth_suffix,
        executive_summary=_executive_summary(session),
        drift_table=_render_drift_table(session),
        system_info_html=system_info_html,
        methods_html=methods_html,
        findings_table=_render_findings_table(session),
        mitre_table=_render_mitre_threat_intel(session),
        correlation_table=_render_correlation_table(session),
        devices_table=_render_devices_table(session),
        controls_table=_render_controls_table(session),
        security_testing_matrix=_render_security_testing_matrix(session),
        detection_metrics=_render_detection_metrics(session),
        events_table=_render_events_table(session),
        limitations_html=limitations_html,
        custody_table=_render_custody_table(session),
        version=_esc(version),
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_out, encoding="utf-8")
    return output_path
