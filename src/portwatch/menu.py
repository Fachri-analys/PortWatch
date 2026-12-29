"""Interactive Workflow Orchestration.

Implements the fixed workflow:
  Startup -> System Check -> Main Menu -> Module Selection -> Validation ->
  Data Collection -> Analysis -> Results -> Export -> Back or Exit

Design notes
------------
- A module that is unavailable (missing dependency, non-Windows, denied
  access) is skipped with a clear message; it never aborts the whole app.
- State-changing actions (currently: writing a benign scenario marker
  file) require explicit interactive confirmation before they run.
- Output stays terse: short status lines, no banners, no repeated spam.
- Every export for a given run lands under one per-assessment output
  directory (reports/<engagement-slug>_<run-id>/) rather than a single
  shared reports/ folder, so two different assessments' artifacts (and
  their chain-of-custody hashes) can never collide or overwrite each other.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from . import (
    attack_simulation,
    baseline,
    canary_and_hunt,
    correlation,
    csv_export,
    custody,
    detection_evaluation,
    event_investigation,
    exfiltration_analysis,
    hid_assessment,
    json_export,
    physical_vectors,
    platform_check,
    post_unplug_forensics,
    report,
    research_defenses,
    retention,
    rules,
    security_control_validation,
    security_testing,
    smart_advisor,
    usb_recon,
)
from .banner import display_cli_banner
from .logging_setup import get_logger, setup_logging
from .models import AssessmentSession
from .paths import get_runtime_dir

log = get_logger()

BASE_DIR = get_runtime_dir()
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

MENU_TEXT = """
PortWatch — Windows Security Assessment Toolkit
--------------------------------------------------
 1) USB Reconnaissance
 2) HID Assessment
 3) Security Testing & Validation (authorized local endpoint)
 4) Security Control Validation
 5) Event Investigation
 6) Security Testing Matrix & Detection Evaluation
 7) View Session Summary
 8) Generate HTML Report
 9) Export CSV
10) Export JSON
11) Save Baseline Snapshot
12) Compare Against Baseline (Drift Detection)
13) Write Integrity Manifest (chain of custody)
14) Verify Artifact Integrity (re-hash and compare)
15) Correlate Findings with Event Log (reduce false positives)
16) Exfiltration & Covert Channel Analysis
17) Deep Forensics (Post-Unplug LNK/4688, DMA, BTH, SD, GoodUSB)
18) Incident Storyline & Containment Playbook
19) Smart Allowlist Advisor (90-day expiry draft)
20) Canary Tripwire (Deploy / Check honeyfile)
21) DFIR Artifact Hunt & USBGuard Policy Export
 0) Exit
--------------------------------------------------
"""


def _prompt(text: str) -> str:
    try:
        return input(text).strip()
    except EOFError:
        return ""


def _confirm(text: str) -> bool:
    return _prompt(f"{text} [y/N]: ").lower() == "y"


def _slug(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()
    return slug or "assessment"


def _print_table(headers: list[str], rows: list[list[str]], max_widths: list[int] | None = None) -> None:
    if not rows:
        print("    (No records to display)")
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(str(val)))
    if max_widths:
        for i, max_w in enumerate(max_widths):
            if i < len(widths) and max_w:
                widths[i] = min(widths[i], max_w)

    sep = "  +-" + "-+-".join("-" * w for w in widths) + "-+"
    hdr = "  | " + " | ".join(h.ljust(widths[i])[:widths[i]] for i, h in enumerate(headers)) + " |"
    print(sep)
    print(hdr)
    print(sep)
    for row in rows:
        line = "  | " + " | ".join(str(row[i] if i < len(row) else "").ljust(widths[i])[:widths[i]] for i in range(len(widths))) + " |"
        print(line)
    print(sep)


class PortWatchApp:
    def __init__(self, *, use_mock: bool = False) -> None:
        self.use_mock = use_mock
        self.session = AssessmentSession()
        self.readiness = platform_check.check_system()
        self.canary_records: list[dict] = []
        self.output_dir = REPORTS_DIR  # finalized once the engagement name is known, in startup()
        self.ruleset = rules.RuleSet()  # empty = every module's own built-in defaults apply

    def startup(self) -> bool:
        for line in self.readiness.summary_lines():
            print(f"  {line}")
        for warning in self.readiness.warnings:
            log.warning(warning)
        if not self.readiness.is_windows and not self.use_mock:
            print("Non-Windows system detected. Running in mock-data mode for all modules.")
            self.use_mock = True
        self.session.system_info = {
            "OS": f"Windows {self.readiness.windows_release}" if self.readiness.is_windows else sys.platform,
            "Build": self.readiness.windows_build or "n/a",
            "Elevated": "Yes" if self.readiness.is_admin else "No",
            "Python": self.readiness.python_version,
        }
        self.session.engagement_name = _prompt("Engagement name [Unnamed Engagement]: ") or "Unnamed Engagement"
        self.session.operator = _prompt("Operator name [Unknown]: ") or "Unknown"
        self.session.authorization_reference = _prompt(
            "Authorization reference (SOW/ROE #, optional): "
        )
        rules_path_raw = _prompt("External rules file (JSON, optional, blank to skip): ")
        if rules_path_raw:
            self.ruleset = rules.load_rules(Path(rules_path_raw))
            if not self.ruleset.is_empty:
                self.session.methods_used.append(f"External rules file applied: {rules_path_raw}")
        run_id = self.session.started_at.replace(":", "").replace("-", "").replace("T", "_")
        self.output_dir = REPORTS_DIR / f"{_slug(self.session.engagement_name)}_{run_id}"
        if not self.readiness.is_admin and self.readiness.is_windows:
            self.session.limitations.append(
                "Not running elevated: Security event log and some registry hives may be inaccessible."
            )
        return True

    # ---- Module actions -------------------------------------------------

    def run_usb_recon(self) -> None:
        allow_raw = _prompt("Allowlist (comma-separated VID:PID or device_id, blank for none): ")
        manual_allowlist = [e for e in allow_raw.split(",") if e.strip()]
        allowlist = (manual_allowlist + self.ruleset.usb_allowlist) or None
        devices = usb_recon.enumerate_usb_devices(allowlist, use_mock=self.use_mock)
        self.session.devices = devices
        self.session.methods_used.append(
            "USB/HID registry enumeration (HKLM\\SYSTEM\\...\\Enum) with live-status via CM_Locate_DevNodeW"
        )
        unknown_status = sum(1 for d in devices if d.status.startswith("Unknown"))
        print(f"\n  Found {len(devices)} device(s)." + (f" ({unknown_status} with Unknown live-status)" if unknown_status else ""))
        if devices:
            rows = []
            for d in devices:
                vid_pid = f"{d.vendor_id or '----'}:{d.product_id or '----'}"
                name = d.friendly_name or d.device_class or "(unnamed)"
                mfg = d.manufacturer or "-"
                rows.append([d.status, vid_pid, name, mfg])
            _print_table(["Status", "VID:PID", "Device Name", "Manufacturer"], rows, [12, 9, 40, 30])

    def run_hid_assessment(self) -> None:
        if not self.session.devices:
            print("No devices in session yet — run USB Reconnaissance first.")
            return
        custom_path_raw = _prompt("Additional custom programmable-hardware list JSON (blank to skip): ")
        custom_list = dict(self.ruleset.hid_known_programmable_hardware)
        if custom_path_raw:
            custom_list.update(hid_assessment.load_custom_programmable_hardware_list(Path(custom_path_raw)))
        findings = hid_assessment.assess_hid_devices(
            self.session.devices, custom_programmable_hardware=custom_list or None
        )
        from .models import merge_findings
        new_findings = merge_findings(self.session.findings, findings)
        method_desc = "HID heuristic risk assessment (indicator-based, no auto-verdicts)"
        if method_desc not in self.session.methods_used:
            self.session.methods_used.append(method_desc)
        print(f"\n  HID assessment produced {len(new_findings)} new finding(s) ({len(findings)} total evaluated).")
        if findings:
            rows = []
            for f in findings:
                sev = f.risk_level.value
                conf = f.confidence.value.split(" (")[0]
                title = f.title
                obj = f.affected_object or "-"
                rows.append([sev, conf, title, obj])
            _print_table(["Severity", "Confidence", "Title", "Affected Object"], rows, [8, 10, 44, 30])
            for f in findings:
                if f.verify_command:
                    print(f"    [{f.finding_id}] Verify: {f.verify_command}")

    def run_attack_simulation(self) -> None:
        print("\n=== Security Testing & Validation (Local Endpoint) ===")
        for idx, (tid, spec) in enumerate(security_testing.TEST_CATALOG.items(), start=1):
            print(f"  {idx}) [{spec.module}] {spec.name} ({tid})")
        if not _confirm("Confirm explicit authorization to execute safe local validation tests?"):
            print("Execution aborted: explicit authorization is required.")
            return
        auth_by = _prompt(f"Authorized by [{self.session.operator}]: ") or self.session.operator
        sel = _prompt("Enter test numbers comma-separated or press Enter for ALL: ")
        test_ids = None
        if sel:
            keys = list(security_testing.TEST_CATALOG.keys())
            chosen: list[str] = []
            for tok in sel.split(","):
                tok = tok.strip()
                if tok.isdigit() and 1 <= int(tok) <= len(keys):
                    chosen.append(keys[int(tok) - 1])
                elif tok in security_testing.TEST_CATALOG:
                    chosen.append(tok)
            if not chosen:
                print("No valid test IDs selected.")
                return
            test_ids = chosen

        results = security_testing.execute_security_tests(
            self.session,
            authorized=True,
            authorized_by=auth_by,
            test_ids=test_ids,
            allowlist=list(self.ruleset.usb_allowlist) if self.ruleset.usb_allowlist else None,
            canary_records=self.canary_records,
        )
        m = security_testing.compute_test_matrix(results)
        print(f"\nCoverage: {m['executed_count']}/{m['total_tests']} ({m['coverage_pct']}%) | "
              f"PASS={m['pass_count']} FAIL={m['fail_count']} NOT TESTED={m['not_tested_count']} ERROR={m['error_count']}")
        for r in results:
            print(f"  [{r.status.value:10}] {r.name} ({r.module}) — {r.validation_outcome}")
            print(f"               Result: {r.detection_result} | Auth: {r.authorized_by or '-'} | Time: {r.executed_at or '-'}")
            for ev in r.evidence:
                print(f"               {ev}")

    def run_control_validation(self) -> None:
        results = security_control_validation.run_all_checks(
            baseline=self.ruleset.security_baseline or None
        )
        self.session.control_checks.extend(results)
        self.session.methods_used.append(
            f"Windows security control validation ({len(security_control_validation.ALL_CHECKS)} checks: "
            "registry + PowerShell queries; access failures reported as Unknown, not Non-compliant)"
        )
        compliant = sum(1 for r in results if r.compliant is True)
        non_compliant = sum(1 for r in results if r.compliant is False)
        unknown = sum(1 for r in results if r.compliant is None)
        total = len(results)
        pct = f"{compliant * 100 // total}%" if total else "N/A"
        print(f"\n  {total} control(s) checked: {compliant} compliant, {non_compliant} non-compliant, {unknown} unknown. Compliance: {pct}")
        if results:
            rows = []
            for r in results:
                status_tag = f"[{r.status.value}]"
                rows.append([status_tag, r.category, r.control_name, r.observed_state])
            _print_table(["Status", "Category", "Control", "Observed"], rows, [16, 22, 36, 48])
            for r in results:
                if r.compliant is not True:
                    if r.explanation:
                        print(f"    * {r.control_name}: {r.explanation}")
                    if r.verify_command:
                        print(f"      Verify: {r.verify_command}")
                    if r.recommendation:
                        print(f"      Mitigation: {r.recommendation}")

    def run_event_investigation(self) -> None:
        log_name = _prompt("Log name [System]: ") or "System"
        max_records_raw = _prompt("Max records [200]: ") or "200"
        try:
            max_records = int(max_records_raw)
        except ValueError:
            max_records = 200
        usb_only = _confirm("Filter to USB/HID-relevant events only?")
        event_ids = event_investigation.USB_RELEVANT_EVENT_IDS if usb_only else None
        fetch_cap = min(max_records * 4, 800) if usb_only else max_records
        result = event_investigation.query_events(
            log_name, max_records=fetch_cap, event_ids=event_ids, use_mock=self.use_mock
        )
        events = (
            [e for e in result.events if event_investigation.is_usb_related_event(e)][:max_records]
            if usb_only
            else result.events
        )
        timeline = event_investigation.build_timeline(events)
        self.session.events.extend(timeline)
        self.session.methods_used.append(f"Windows Event Log query ({log_name})")
        if not result.accessible:
            self.session.event_access_issues.append(result.error or f"Could not access log '{log_name}'.")
            print(f"Could NOT access log '{log_name}': {result.error}")
        else:
            print(f"Retrieved {len(timeline)} event record(s) from '{log_name}'.")

    def run_detection_evaluation(self) -> None:
        tests = self.session.security_tests or security_testing.build_default_test_matrix()
        m = security_testing.compute_test_matrix(tests)
        pass_rate = f"{m['pass_rate_pct']:.1f}%" if m["pass_rate_pct"] is not None else "n/a"
        print(f"\n  Security Testing & Validation Matrix ({m['executed_count']}/{m['total_tests']} executed, {m['coverage_pct']}% | Pass rate: {pass_rate})")
        print(f"  PASS: {m['pass_count']} | FAIL: {m['fail_count']} | NOT TESTED: {m['not_tested_count']} | ERROR: {m['error_count']}")
        for t in tests:
            print(f"  - [{t.status.value:10}] {t.name} ({t.module}): {t.detection_result} | {t.validation_outcome}")
        if not self.session.detection_scenarios:
            return
        metrics = detection_evaluation.evaluate(self.session.detection_scenarios)
        if metrics.verified_total == 0:
            print("\n  No metrics computed: no verified scenarios yet.")
            return
        print(f"""
  Detection Evaluation ({metrics.verified_total} verified, {metrics.excluded_pending} pending)
  ┌──────────┬──────────┬──────────┬──────────┐
  │ TP: {str(metrics.true_positive):>4} │ TN: {str(metrics.true_negative):>4} │ FP: {str(metrics.false_positive):>4} │ FN: {str(metrics.false_negative):>4} │
  ├──────────┴──────────┴──────────┴──────────┤
  │ Precision: {metrics.precision:<10} Recall: {metrics.recall:<11}│
  │ Accuracy:  {metrics.accuracy:<10} F1:     {metrics.f1_score:<11}│
  └───────────────────────────────────────────┘""")

    def view_summary(self) -> None:
        s = self.session
        total_devices = len(s.devices)
        present = sum(1 for d in s.devices if d.status == "Present")
        historical = total_devices - present
        total_findings = len(s.findings)
        high_crit = sum(1 for f in s.findings if f.risk_level.value in ("High", "Critical"))
        med = sum(1 for f in s.findings if f.risk_level.value == "Medium")
        low_info = total_findings - high_crit - med
        total_controls = len(s.control_checks)
        ctrl_pass = sum(1 for c in s.control_checks if c.compliant is True)
        ctrl_fail = sum(1 for c in s.control_checks if c.compliant is False)
        ctrl_pct = f"{ctrl_pass * 100 // total_controls}%" if total_controls else "N/A"

        print(f"""
  ┌──────────────────────────────────────────────────────┐
  │  PORTWATCH SESSION SCORECARD                         │
  ├──────────────────────────────────────────────────────┤
  │  Engagement : {s.engagement_name:<40}│
  │  Operator   : {s.operator:<40}│
  ├──────────────────────────────────────────────────────┤
  │  Devices    : {total_devices:<6} (Present: {present}, Historical: {str(historical) + ')':<10}│
  │  Findings   : {total_findings:<6} (H/C: {high_crit}, Med: {med}, L/I: {str(low_info) + ')':<11}│
  │  Controls   : {total_controls:<6} (Pass: {ctrl_pass}, Fail: {ctrl_fail}, Comp: {str(ctrl_pct) + ')':<6}│
  │  Events     : {len(s.events):<40}│
  │  Scenarios  : {len(s.detection_scenarios):<40}│
  ├──────────────────────────────────────────────────────┤
  │  Output Dir : {str(self.output_dir)[:40]:<40}│
  └──────────────────────────────────────────────────────┘""")

    def generate_report(self) -> None:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        out = self.output_dir / "portwatch_report.html"
        path = report.generate_html_report(self.session, out)
        custody.record_artifact(self.session, path)
        print(f"HTML Report written: {path}")
        pdf_out = self.output_dir / "portwatch_report.pdf"
        try:
            from .pdf_report import generate_pdf_report
            generate_pdf_report(self.session, pdf_out)
            custody.record_artifact(self.session, pdf_out)
            print(f"Executive PDF Report written: {pdf_out}")
        except Exception as exc:
            log.warning("PDF report generation skipped: %s", exc)
        retention.prune_old_artifacts(
            REPORTS_DIR,
            LOGS_DIR,
            max_keep=50,
            max_age_days=30,
            exclude_dir=self.output_dir,
        )

    def export_csv(self) -> None:
        out_dir = self.output_dir / "csv"
        paths = csv_export.export_all(self.session, out_dir)
        for p in paths:
            custody.record_artifact(self.session, p)
            print(f"Exported: {p}")

    def export_json(self) -> None:
        out = self.output_dir / "portwatch_session.json"
        path = json_export.export_json(self.session, out)
        custody.record_artifact(self.session, path)
        print(f"JSON exported: {path}")

    def save_baseline(self) -> None:
        out_raw = _prompt(f"Baseline file path [{self.output_dir / 'baseline.json'}]: ") or str(self.output_dir / "baseline.json")
        path = baseline.save_snapshot(self.session, Path(out_raw))
        print(f"Baseline saved: {path}")

    def compare_baseline(self) -> None:
        in_raw = _prompt("Baseline file path to compare against: ")
        if not in_raw:
            print("Baseline file path required.")
            return
        try:
            snap = baseline.load_snapshot(Path(in_raw))
        except (OSError, ValueError) as exc:
            print(f"Could not read baseline: {exc}")
            return
        drift = baseline.compare_to_baseline(self.session, snap)
        self.session.drift_items = drift
        if not drift:
            print("No drift detected against baseline.")
            return
        for d in drift:
            print(f"[{d.risk_level.value}] {d.category}/{d.change_type}: {d.detail}")

    def write_manifest(self) -> None:
        if not self.session.custody_log:
            print("No artifacts recorded yet — generate a report/export first.")
            return
        path = custody.write_manifest(self.session, self.output_dir)
        print(f"Integrity manifest written: {path}")

    def verify_artifact_integrity(self) -> None:
        if not self.session.custody_log:
            print("No artifacts recorded yet — generate a report/export first.")
            return
        results = custody.verify_all(self.session)
        failed = [r for r in results if not r.ok]
        for r in results:
            status = "OK" if r.ok else f"FAILED ({r.error or 'hash mismatch'})"
            print(f"  {r.artifact}: {status}")
        if failed:
            print(f"{len(failed)} of {len(results)} artifact(s) FAILED integrity verification.")
        else:
            print(f"All {len(results)} artifact(s) verified OK.")

    def run_correlation(self) -> None:
        if not self.session.findings:
            print("No findings to correlate yet — run HID Assessment first.")
            return
        results = correlation.correlate_findings_with_events(self.session)
        self.session.correlation_results = results
        if not results:
            print("No findings were eligible for correlation (none have a VID:PID-shaped affected_object).")
            return
        corroborated = sum(1 for r in results if r.corroborated)
        not_attempted = sum(1 for r in results if not r.attempted)
        print(f"{len(results)} finding(s) checked: {corroborated} corroborated, {not_attempted} could not be correlated.")

    def run_exfiltration_analysis(self) -> None:
        if not self.session.devices:
            print("No devices in session yet — run USB Reconnaissance first.")
            return
        if not self.session.control_checks and not self.use_mock:
            self.session.control_checks = security_control_validation.run_all_checks(
                baseline=self.ruleset.security_baseline or None
            )
        from .models import merge_findings
        findings = exfiltration_analysis.analyze_suspicious_exfiltration(
            self.session.devices,
            self.session.control_checks or None,
            use_mock=self.use_mock,
        )
        new_findings = merge_findings(self.session.findings, findings)
        print(f"\n  Exfiltration analysis produced {len(new_findings)} new finding(s) ({len(findings)} evaluated).")
        for f in new_findings:
            print(f"    [{f.risk_level.value}] {f.title}")
            if f.verify_command:
                print(f"      Verify: {f.verify_command}")

    def run_deep_forensics(self) -> None:
        if not self.session.devices:
            print("No devices in session yet — run USB Reconnaissance first.")
            return
        from .models import merge_findings
        post_findings, access_note = post_unplug_forensics.analyze_post_unplug_forensics(use_mock=self.use_mock)
        if access_note and access_note not in self.session.event_access_issues:
            self.session.event_access_issues.append(access_note)
        phys_findings = physical_vectors.analyze_non_usb_physical_vectors(self.session.devices, use_mock=self.use_mock)
        goodusb_findings = research_defenses.evaluate_goodusb_expectation(self.session.devices)
        new_findings = merge_findings(self.session.findings, post_findings + phys_findings + goodusb_findings)
        print(f"\n  Deep forensics produced {len(new_findings)} new finding(s).")
        if access_note:
            print(f"  Note: {access_note}")
        for f in new_findings:
            print(f"    [{f.risk_level.value}] {f.title}")

    def show_storyline_and_playbook(self) -> None:
        pack = smart_advisor.build_incident_storyline_and_playbook(self.session)
        print(f"\n  Blast-Radius Score: {pack['blast_radius_score']}/100 ({pack['posture']})")
        for item in pack["storyline"]:
            print(f"  - {item['vector']} ({item['highest_risk']}): {item['summary']}")
        pb = pack["playbook"]
        for label, cmds in [
            ("Forensic Hash", pb["forensic_preservation"]),
            ("Isolate Device", pb["device_isolation"]),
            ("Harden Policy", pb["policy_hardening"]),
            ("Rollback", pb["rollback_commands"]),
        ]:
            for cmd in cmds:
                print(f"    [{label}] {cmd}")

    def show_allowlist_advisor(self) -> None:
        import json
        if not self.session.devices:
            print("No devices in session yet — run USB Reconnaissance first.")
            return
        draft = smart_advisor.suggest_safe_allowlist(self.session.devices, self.session.findings, expiry_days=90)
        print(f"\n  Recommended safe devices: {draft['recommended_count']} | Excluded: {draft['excluded_count']} | Expires: {draft['expires_at']}")
        print(json.dumps(draft["rules_snippet"], indent=2))

    def manage_canary_tripwire(self) -> None:
        sub = _prompt("Canary action — (d)eploy or (c)heck [d/c]: ").lower()
        if sub == "d":
            rec = canary_and_hunt.deploy_usb_canary(self.output_dir / "canary_zone")
            self.canary_records.append(rec)
            print(f"  Canary deployed: {rec['canary_id']} -> {rec['path']}")
        elif sub == "c":
            if not self.canary_records:
                print("  No canary deployed in this session yet.")
                return
            from .models import merge_findings
            hits = []
            for rec in self.canary_records:
                hits.extend(canary_and_hunt.check_usb_canary_tripwire(rec, use_mock=self.use_mock))
            new_hits = merge_findings(self.session.findings, hits)
            print(f"  Canary check complete: {len(new_hits)} new alert(s).")
            for f in new_hits:
                print(f"    [{f.risk_level.value}] {f.title}")
        else:
            print("  Cancelled.")

    def run_artifact_hunt(self) -> None:
        hunt = canary_and_hunt.run_usb_artifact_hunt(use_mock=self.use_mock)
        print(f"\n  Artifact Hunt: {hunt['total_artifacts']} item(s) found.")
        for m in hunt["mounted_usb_drive_mappings"][:10]:
            print(f"    [Mounted] {m}")
        for u in hunt["usbstor_registry_families"][:10]:
            print(f"    [USBSTOR] {u}")
        if self.session.devices:
            rules_out = canary_and_hunt.export_usbguard_style_rules(self.session.devices)
            print(f"  USBGuard-style rules generated: {len(rules_out)}")
            for r in rules_out[:5]:
                print(f"    {r}")

    # ---- Main loop --------------------------------------------------------

    def run(self) -> None:
        self.startup()
        actions = {
            "1": self.run_usb_recon,
            "2": self.run_hid_assessment,
            "3": self.run_attack_simulation,
            "4": self.run_control_validation,
            "5": self.run_event_investigation,
            "6": self.run_detection_evaluation,
            "7": self.view_summary,
            "8": self.generate_report,
            "9": self.export_csv,
            "10": self.export_json,
            "11": self.save_baseline,
            "12": self.compare_baseline,
            "13": self.write_manifest,
            "14": self.verify_artifact_integrity,
            "15": self.run_correlation,
            "16": self.run_exfiltration_analysis,
            "17": self.run_deep_forensics,
            "18": self.show_storyline_and_playbook,
            "19": self.show_allowlist_advisor,
            "20": self.manage_canary_tripwire,
            "21": self.run_artifact_hunt,
        }
        while True:
            print(MENU_TEXT)
            choice = _prompt("Select an option: ")
            if choice == "0":
                print("Exiting PortWatch. Goodbye.")
                return
            action = actions.get(choice)
            if not action:
                print("Invalid option.")
                continue
            try:
                action()
            except KeyboardInterrupt:
                print("\nInterrupted — returning to main menu.")
            except Exception as exc:
                log.error("Unhandled error in action '%s': %s", choice, exc)
                print(f"An error occurred: {exc}")


def main() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    setup_logging(LOGS_DIR)
    use_mock = "--mock" in sys.argv
    app = PortWatchApp(use_mock=use_mock)
    app.run()
