"""Service layer for PortWatch.

Encapsulates all business logic, session orchestration, and module invocations
so that both the CLI (menu.py) and the Local Web Dashboard (FastAPI) share
an identical, authoritative engine without code duplication.
"""
from __future__ import annotations

import json
import os
import platform
import re
import sys
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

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
    security_testing,
    research_defenses,
    retention,
    rules,
    security_control_validation,
    smart_advisor,
    soar_ticketing,
    usb_recon,
)
from .active_defense import ActiveDefenseManager, QuarantineAction, QuarantineRecord
from .db.repository import SessionRepository
from .device_watcher import USBDeviceWatcher
from .fingerprint import DeviceFingerprinter, FingerprintResult
from .hardware_emulation import (
    BOARD_PROFILES,
    DuckyScriptAnalyzer,
    MicrocontrollerProfile,
    ScriptAnalysisResult,
    TargetPlatform,
    generate_benign_poc_script,
    generate_tinyusb_descriptor_header,
)
from .hid_descriptor import HIDDescriptorAnalyzer, HIDStructureAnalysis
from .keystroke_shield import KeystrokeMetrics, KeystrokeShield
from .log_streaming import AlertManager, LogEvent, LogStreamer, StreamConfig, StreamTarget
from .logging_setup import get_logger
from .paths import get_runtime_dir
from .mitre_mapping import auto_map_findings, generate_attack_navigator_layer
from .models import (
    AssessmentSession,
    ControlCheckResult,
    CorrelationResult,
    DetectionScenario,
    DriftItem,
    EventRecord,
    Finding,
    merge_findings,
    RiskLevel,
    SecurityTestResult,
    USBDevice,
)
from .plugins import registry
from .pdf_report import generate_pdf_report
from .schemas import EngagementConfigSchema
from .setupapi_forensics import SetupapiDeviceEntry, SetupapiForensicParser
from .sigma_engine import SigmaEvaluator, SigmaMatchResult, SigmaParser, SigmaRule
from .topology_visualizer import TopologyNode, USBTopologyBuilder
from .usb_fuzz import DriverRobustnessEvaluator, RobustnessScorecard
from .yara_engine import YaraEngine, YaraMatchResult

log = get_logger()

BASE_DIR = get_runtime_dir()
REPORTS_DIR = BASE_DIR / "reports"


def _slug(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()
    return slug or "assessment"


class PortWatchService:
    """Thread-safe orchestrator managing an active AssessmentSession."""

    def __init__(self, *, use_mock: bool = False, engagement_name: str = "Local Assessment", operator: str = "Analyst") -> None:
        self._lock = threading.RLock()
        self.use_mock = use_mock
        self.readiness = platform_check.check_system()
        if not self.readiness.is_windows and not self.use_mock:
            self.use_mock = True
        self.ruleset = rules.RuleSet()
        self.session = AssessmentSession()
        self.session.engagement_name = engagement_name
        self.session.operator = operator
        self.session.system_info = {
            "OS": f"Windows {self.readiness.windows_release}" if self.readiness.is_windows else sys.platform,
            "Build": self.readiness.windows_build or "n/a",
            "Elevated": "Yes" if self.readiness.is_admin else "No",
            "Python": self.readiness.python_version,
            "Hostname": platform.node(),
            "Architecture": platform.machine(),
        }
        run_id = self.session.started_at.replace(":", "").replace("-", "").replace("T", "_")
        self.output_dir: Path = REPORTS_DIR / f"{_slug(self.session.engagement_name)}_{run_id}"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.repository = SessionRepository()
        self.plugins = registry
        self.alert_manager = AlertManager()
        webhook_url = os.getenv("PORTWATCH_WEBHOOK_URL", "").strip()
        if webhook_url:
            from .log_streaming import StreamConfig, StreamTarget
            self.alert_manager.configure(
                StreamConfig(
                    target_type=StreamTarget.WEBHOOK,
                    url=webhook_url,
                    api_key=os.getenv("PORTWATCH_WEBHOOK_API_KEY") or None,
                )
            )
        self.yara_engine = YaraEngine()
        self.sigma_parser = SigmaParser()
        self.sigma_evaluator = SigmaEvaluator()
        self.watcher: Optional[USBDeviceWatcher] = None
        self.defense_manager = ActiveDefenseManager(dry_run=True)
        self.keystroke_shield = KeystrokeShield()
        self.ticket_connector = soar_ticketing.TicketConnector()
        self.canary_records: list[dict[str, Any]] = []

        if not self.readiness.is_admin and self.readiness.is_windows:
            self.session.limitations.append(
                "Not running elevated: Security event log and some registry hives may be inaccessible."
            )

    def save_session_to_db(self) -> int:
        """Persist current session to the configured database (SQLite or PostgreSQL)."""
        with self._lock:
            record_id = self.repository.save(self.session, output_dir=str(self.output_dir))
            log.info("PortWatchService: Saved session '%s' to database with ID %d", self.session.engagement_name, record_id)
            return record_id

    def load_session_from_db(self, session_id: int) -> bool:
        """Load an assessment session from the database into the active memory state."""
        with self._lock:
            loaded = self.repository.get_by_id(session_id)
            if loaded:
                self.session = loaded
                log.info("PortWatchService: Loaded session ID %d from database", session_id)
                return True
            return False

    def list_db_sessions(self) -> list[dict[str, str | int]]:
        """List all assessment sessions stored in the database."""
        return self.repository.list_all()

    # -------------------------------------------------------------------------
    # State & Overview
    # -------------------------------------------------------------------------

    def get_readiness_info(self) -> dict[str, Any]:
        """Return system readiness check as a serializable dict."""
        with self._lock:
            return {
                "is_windows": self.readiness.is_windows,
                "is_admin": self.readiness.is_admin,
                "hostname": platform.node(),
                "os_release": f"Windows {self.readiness.windows_release}" if self.readiness.windows_release else platform.platform(),
                "windows_build": self.readiness.windows_build,
                "architecture": platform.machine(),
                "python_version": self.readiness.python_version,
                "dependencies": [
                    {"name": d.name, "available": d.available, "detail": d.detail}
                    for d in self.readiness.dependencies
                ],
                "summary_lines": self.readiness.summary_lines(),
                "use_mock": self.use_mock,
            }

    def get_session_summary(self) -> dict[str, Any]:
        """Return a statistical overview of the current session."""
        with self._lock:
            s = self.session
            findings_by_risk = {r.value: 0 for r in RiskLevel}
            for f in s.findings:
                findings_by_risk[f.risk_level.value] = findings_by_risk.get(f.risk_level.value, 0) + 1

            controls_pass = sum(1 for c in s.control_checks if c.compliant is True)
            controls_fail = sum(1 for c in s.control_checks if c.compliant is False)
            controls_unknown = sum(1 for c in s.control_checks if c.compliant is None)

            return {
                "engagement_name": s.engagement_name,
                "operator": s.operator,
                "started_at": s.started_at,
                "output_dir": str(self.output_dir),
                "device_count": len(s.devices),
                "finding_count": len(s.findings),
                "findings_by_risk": findings_by_risk,
                "control_count": len(s.control_checks),
                "controls_summary": {
                    "pass": controls_pass,
                    "fail": controls_fail,
                    "unknown": controls_unknown,
                },
                "event_count": len(s.events),
                "scenario_count": len(s.detection_scenarios),
                "validation_summary": security_testing.compute_test_matrix(s.security_tests),
                "drift_count": len(s.drift_items),
                "artifacts_count": len(s.custody_log),
                "methods_used": s.methods_used,
                "limitations": s.limitations,
            }

    def reset_session(self, engagement_name: str = "Local Assessment", operator: str = "Analyst") -> None:
        """Reset the active session to a fresh state."""
        with self._lock:
            self.session = AssessmentSession()
            self.session.engagement_name = engagement_name
            self.session.operator = operator
            self.session.system_info = {
                "OS": f"Windows {self.readiness.windows_release}" if self.readiness.is_windows else sys.platform,
                "Build": self.readiness.windows_build or "n/a",
                "Elevated": "Yes" if self.readiness.is_admin else "No",
                "Python": self.readiness.python_version,
                "Hostname": platform.node(),
                "Architecture": platform.machine(),
            }
            run_id = self.session.started_at.replace(":", "").replace("-", "").replace("T", "_")
            self.output_dir = REPORTS_DIR / f"{_slug(self.session.engagement_name)}_{run_id}"
            self.output_dir.mkdir(parents=True, exist_ok=True)

    # -------------------------------------------------------------------------
    # Reconnaissance & Assessment Actions
    # -------------------------------------------------------------------------

    def run_usb_recon(self, allowlist: Optional[list[str]] = None, *, use_mock: Optional[bool] = None) -> list[USBDevice]:
        """Perform USB & HID hardware registry enumeration."""
        with self._lock:
            effective_mock = self.use_mock if use_mock is None else use_mock
            effective_allowlist = (allowlist or []) + self.ruleset.usb_allowlist or None
            devices = usb_recon.enumerate_usb_devices(effective_allowlist, use_mock=effective_mock)
            self.session.devices = devices
            method_desc = "USB/HID registry enumeration (HKLM\\SYSTEM\\...\\Enum) with live-status via CM_Locate_DevNodeW"
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)
            log.info("PortWatchService: USB recon complete with %d device(s).", len(devices))
            return devices

    def run_hid_assessment(self, custom_programmable_hardware: Optional[dict[str, str]] = None) -> list[Finding]:
        """Run heuristic checks on discovered HID devices for BadUSB/keystroke injector indicators."""
        with self._lock:
            if not self.session.devices:
                # Run recon first if no devices recorded
                self.run_usb_recon()

            custom_list = dict(self.ruleset.hid_known_programmable_hardware)
            if custom_programmable_hardware:
                custom_list.update(custom_programmable_hardware)

            findings = hid_assessment.assess_hid_devices(
                self.session.devices, custom_programmable_hardware=custom_list or None
            )
            new_findings = merge_findings(self.session.findings, findings)

            method_desc = "HID heuristic risk assessment (indicator-based, no auto-verdicts)"
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)

            log.info("PortWatchService: HID assessment produced %d new finding(s).", len(new_findings))
            for f in new_findings:
                if f.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                    self.alert_manager.alert_finding(f)
            return new_findings

    def run_control_validation(self) -> list[ControlCheckResult]:
        """Validate local Windows security controls (BitLocker, USB restriction, autorun, audit)."""
        with self._lock:
            results = security_control_validation.run_all_checks(
                baseline=self.ruleset.security_baseline or None
            )
            self.session.control_checks = results
            method_desc = (
                f"Windows security control validation ({len(security_control_validation.ALL_CHECKS)} checks: "
                "registry + PowerShell queries; access failures reported as Unknown, not Non-compliant)"
            )
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)
            log.info("PortWatchService: Control validation complete (%d checks).", len(results))
            return results

    def run_exfiltration_analysis(self, *, recent_minutes: int = 60) -> list[Finding]:
        """Analyze USB storage/covert channels and removable drives for data exfiltration risk."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            if not self.session.control_checks and not self.use_mock:
                self.run_control_validation()
            findings = exfiltration_analysis.analyze_suspicious_exfiltration(
                self.session.devices,
                self.session.control_checks or None,
                use_mock=self.use_mock,
                recent_minutes=recent_minutes,
            )
            new_findings = merge_findings(self.session.findings, findings)

            method_desc = "USB data exfiltration & removable volume activity analysis (USBSTOR/RNDIS + recent writes)"
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)

            log.info("PortWatchService: Exfiltration analysis produced %d new finding(s).", len(new_findings))
            for f in new_findings:
                if f.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                    self.alert_manager.alert_finding(f)
            return new_findings

    def get_incident_storyline_and_playbook(self) -> dict[str, Any]:
        """Build Blast-Radius Score, Incident Storyline, and reversible Containment Playbook."""
        with self._lock:
            return smart_advisor.build_incident_storyline_and_playbook(self.session)

    def get_smart_allowlist_draft(self, *, expiry_days: int = 90) -> dict[str, Any]:
        """Generate an expiry-aware rules.json allowlist draft from verified devices."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            return smart_advisor.suggest_safe_allowlist(
                self.session.devices,
                self.session.findings,
                expiry_days=expiry_days,
            )

    def run_deep_physical_and_post_unplug(self) -> list[Finding]:
        """Run post-unplug LNK/4688 forensics and non-USB physical vector checks (DMA/BTH/SD)."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            post_findings, access_note = post_unplug_forensics.analyze_post_unplug_forensics(
                use_mock=self.use_mock
            )
            if access_note and access_note not in self.session.event_access_issues:
                self.session.event_access_issues.append(access_note)
            phys_findings = physical_vectors.analyze_non_usb_physical_vectors(
                self.session.devices, use_mock=self.use_mock
            )
            goodusb_findings = research_defenses.evaluate_goodusb_expectation(self.session.devices)
            proc_events = [
                {
                    "process_name": e.message,
                    "timestamp": e.time_created,
                    "command_line": e.message[:180],
                }
                for e in self.session.events
                if e.event_id == 4688
            ]
            hid_shell_findings = (
                research_defenses.correlate_hid_shell_window(self.session.devices, proc_events)
                if proc_events
                else []
            )
            new_findings = merge_findings(
                self.session.findings,
                post_findings + phys_findings + goodusb_findings + hid_shell_findings,
            )
            for f in new_findings:
                if f.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                    self.alert_manager.alert_finding(f)
            return new_findings

    def deploy_canary_tripwire(self, target_dir: Optional[Path] = None) -> dict[str, Any]:
        """Deploy a Canarytokens-style USB honeyfile and track it in this session."""
        with self._lock:
            dest = target_dir or (self.output_dir / "canary_zone")
            rec = canary_and_hunt.deploy_usb_canary(dest)
            self.canary_records.append(rec)
            return rec

    def check_canary_tripwires(self) -> list[Finding]:
        """Verify all deployed canary honeyfiles and detect copies on removable drives."""
        with self._lock:
            all_hits: list[Finding] = []
            for rec in self.canary_records:
                all_hits.extend(canary_and_hunt.check_usb_canary_tripwire(rec, use_mock=self.use_mock))
            new_findings = merge_findings(self.session.findings, all_hits)
            for f in new_findings:
                if f.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                    self.alert_manager.alert_finding(f)
            return new_findings

    def run_artifact_hunt_and_usbguard_export(self) -> dict[str, Any]:
        """Run Velociraptor-style USB artifact hunt + USBGuard-style policy export."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            hunt = canary_and_hunt.run_usb_artifact_hunt(use_mock=self.use_mock)
            usbguard_rules = canary_and_hunt.export_usbguard_style_rules(self.session.devices)
            return {
                "artifact_hunt": hunt,
                "usbguard_rules": usbguard_rules,
            }

    def run_event_investigation(
        self,
        log_name: str = "System",
        max_records: int = 200,
        *,
        usb_only: bool = False,
        use_mock: Optional[bool] = None,
    ) -> list[EventRecord]:
        """Query Windows Event Log for USB device connection/driver installation events."""
        with self._lock:
            effective_mock = self.use_mock if use_mock is None else use_mock
            ev_ids = event_investigation.USB_RELEVANT_EVENT_IDS if usb_only else None
            fetch_cap = min(max_records * 4, 800) if usb_only else max_records
            result = event_investigation.query_events(
                log_name, event_ids=ev_ids, max_records=fetch_cap, use_mock=effective_mock
            )
            events = result.events
            if usb_only:
                events = [e for e in events if event_investigation.is_usb_related_event(e)][:max_records]
            timeline = event_investigation.build_timeline(events)
            self.session.events = timeline
            method_desc = f"Windows Event Log query ({log_name}{' [USB/HID Only]' if usb_only else ''})"
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)

            if not result.accessible and result.error:
                if result.error not in self.session.event_access_issues:
                    self.session.event_access_issues.append(result.error)
            log.info("PortWatchService: Event investigation complete (%d events).", len(timeline))
            return timeline

    def run_detection_evaluation(self) -> dict[str, Any]:
        """Evaluate detection metrics against recorded scenarios."""
        with self._lock:
            if not self.session.detection_scenarios:
                return {
                    "verified_total": 0,
                    "excluded_pending": 0,
                    "true_positive": 0,
                    "true_negative": 0,
                    "false_positive": 0,
                    "false_negative": 0,
                    "precision": None,
                    "recall": None,
                    "accuracy": None,
                    "f1_score": None,
                }

            metrics = detection_evaluation.evaluate(self.session.detection_scenarios)
            return {
                "verified_total": metrics.verified_total,
                "excluded_pending": metrics.excluded_pending,
                "true_positive": metrics.true_positive,
                "true_negative": metrics.true_negative,
                "false_positive": metrics.false_positive,
                "false_negative": metrics.false_negative,
                "precision": metrics.precision,
                "recall": metrics.recall,
                "accuracy": metrics.accuracy,
                "f1_score": metrics.f1_score,
            }

    def record_attack_scenario(
        self,
        name: str,
        description: str,
        expected_detection: bool,
        template_key: Optional[str] = None,
        write_marker: bool = False,
        actual_detection: Optional[bool] = None,
        evidence: Optional[str] = None,
    ) -> DetectionScenario:
        """Create and track an authorized detection scenario."""
        with self._lock:
            if template_key and template_key in attack_simulation.list_scenario_templates():
                scenario = attack_simulation.build_scenario_from_template(template_key, custom_name=name or None)
            else:
                scenario = attack_simulation.build_scenario(name, description, expected_detection)

            if write_marker:
                marker_dir = self.output_dir / "markers"
                marker_dir.mkdir(parents=True, exist_ok=True)
                attack_simulation.write_benign_marker(marker_dir, scenario.name, confirmed=True)

            if actual_detection is not None and evidence:
                attack_simulation.record_actual_detection(scenario, actual_detection, evidence)

            self.session.detection_scenarios.append(scenario)
            method_desc = "Controlled scenario tracking via scenario library (no offensive payload executed)"
            if method_desc not in self.session.methods_used:
                self.session.methods_used.append(method_desc)

            return scenario

    def verify_attack_scenario(self, index: int, actual_detection: bool, evidence: str) -> DetectionScenario:
        """Record analyst-verified detection outcome for a previously created scenario."""
        with self._lock:
            if index < 0 or index >= len(self.session.detection_scenarios):
                raise IndexError(f"Scenario index {index} out of range.")
            scenario = self.session.detection_scenarios[index]
            attack_simulation.record_actual_detection(scenario, actual_detection, evidence)
            return scenario

    def get_security_tests(self) -> list[SecurityTestResult]:
        """Return current security validation tests (defaulting to NOT TESTED matrix)."""
        with self._lock:
            if not self.session.security_tests:
                self.session.security_tests = security_testing.build_default_test_matrix()
            return list(self.session.security_tests)

    def get_security_test_matrix(self) -> dict[str, Any]:
        """Return real test coverage and PASS/FAIL/NOT TESTED/ERROR matrix summary."""
        with self._lock:
            return security_testing.compute_test_matrix(self.session.security_tests)

    def run_security_tests(
        self,
        *,
        authorized: bool,
        authorized_by: str = "",
        test_ids: Optional[list[str]] = None,
    ) -> list[SecurityTestResult]:
        """Execute real, authorized local endpoint security validation tests."""
        with self._lock:
            allowlist = list(self.ruleset.usb_allowlist) if self.ruleset.usb_allowlist else None
            return security_testing.execute_security_tests(
                self.session,
                authorized=authorized,
                authorized_by=authorized_by,
                test_ids=test_ids,
                allowlist=allowlist,
                canary_records=self.canary_records,
            )

    def run_correlation(self) -> list[CorrelationResult]:
        """Correlate recorded findings with Windows event log timeline to suppress false positives."""
        with self._lock:
            if not self.session.findings:
                return []
            correlations = correlation.correlate_findings_with_events(self.session)
            self.session.correlations = correlations
            return correlations

    # -------------------------------------------------------------------------
    # Advanced Hardware & USB/HID Capabilities (Phase 2)
    # -------------------------------------------------------------------------

    def fingerprint_devices(self) -> list[FingerprintResult]:
        """Run heuristic fingerprinting on all session devices to detect spoofing."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            return DeviceFingerprinter.fingerprint_all(self.session.devices)

    def evaluate_driver_robustness(self) -> RobustnessScorecard:
        """Run safe descriptor fuzzing suite to evaluate local driver parsing resilience."""
        return DriverRobustnessEvaluator.evaluate()

    def analyze_ducky_script(self, script_text: str) -> ScriptAnalysisResult:
        """Parse and analyze DuckyScript payload for timing and risk metrics."""
        return DuckyScriptAnalyzer.analyze(script_text)

    def get_hardware_profiles(self) -> dict[str, dict[str, Any]]:
        """Retrieve target microcontroller profiles for ESP32-S3, LilyGO, Teensy."""
        return {
            platform.value: {
                "platform": prof.platform.value,
                "board_name": prof.board_name,
                "default_vid": prof.default_vid,
                "default_pid": prof.default_pid,
                "usb_mode": prof.usb_mode,
                "has_sd_storage": prof.has_sd_storage,
                "notes": prof.notes,
            }
            for platform, prof in BOARD_PROFILES.items()
        }

    def generate_benign_marker_script(self, marker_path: str = r"%TEMP%\portwatch_proof.txt") -> str:
        """Generate a benign proof-of-concept audit script."""
        return generate_benign_poc_script(marker_path=marker_path)

    # -------------------------------------------------------------------------
    # Threat Detection & Intelligence Integration (Phase 3)
    # -------------------------------------------------------------------------

    def evaluate_sigma_rules(self, custom_rules: Optional[list[SigmaRule]] = None) -> list[SigmaMatchResult]:
        """Evaluate Sigma rules against all collected session events."""
        with self._lock:
            rules = custom_rules or self.ruleset.sigma_rules or self.sigma_parser.load_builtins()
            matches = self.sigma_evaluator.evaluate_all(rules, self.session.events)
            log.info("PortWatchService: Evaluated %d Sigma rule(s), found %d match(es)", len(rules), len(matches))
            return matches

    def scan_artifacts_yara(self, data_or_path: bytes | Path | str) -> list[YaraMatchResult]:
        """Inspect a file or raw bytes for BadUSB / suspicious payloads using YARA engine."""
        with self._lock:
            if isinstance(data_or_path, bytes):
                return self.yara_engine.scan_bytes(data_or_path)
            path = Path(data_or_path)
            return self.yara_engine.scan_file(path)

    def get_mitre_mapping(self) -> list[dict[str, Any]]:
        """Generate enriched MITRE ATT&CK mapping for current session findings."""
        with self._lock:
            return auto_map_findings(self.session.findings)

    def export_attack_navigator_layer(self, output_path: Optional[Path] = None) -> dict[str, Any]:
        """Export session MITRE techniques to an ATT&CK Navigator JSON layer."""
        with self._lock:
            layer = generate_attack_navigator_layer(
                self.session.findings, layer_name=f"PortWatch - {self.session.engagement_name}"
            )
            if output_path:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(json.dumps(layer, indent=2), encoding="utf-8")
                custody.record_artifact(self.session, output_path)
            return layer

    def configure_log_streamer(self, config: StreamConfig) -> LogStreamer:
        """Configure and register a new real-time log streamer (Syslog / Webhook)."""
        streamer = LogStreamer(config)
        self.alert_manager.add_streamer(streamer)
        return streamer

    def stream_finding_alert(self, finding: Finding) -> None:
        """Forward finding to active SIEM / Webhook streamers."""
        self.alert_manager.alert_finding(finding)

    def stream_device_alert(self, device: USBDevice, change_type: str = "connected") -> None:
        """Forward USB device insertion/removal alert to streamers."""
        self.alert_manager.alert_device_change(device, change_type)

    def analyze_hid_descriptor_structure(self, device: USBDevice) -> HIDStructureAnalysis:
        """Analyze low-level descriptor hierarchy and composite profile signatures."""
        return HIDDescriptorAnalyzer.analyze_device_structure(device)

    def start_device_watcher(
        self,
        poll_interval: float = 2.0,
        on_arrival: Optional[Callable[[USBDevice], None]] = None,
        on_removal: Optional[Callable[[USBDevice], None]] = None,
    ) -> USBDeviceWatcher:
        """Start continuous background monitoring for real-time USB plug/unplug events."""
        with self._lock:
            if self.watcher and self.watcher.is_running():
                return self.watcher

            def _handle_arrived(dev: USBDevice) -> None:
                self.stream_device_alert(dev, "connected")
                if on_arrival:
                    on_arrival(dev)

            def _handle_removed(dev: USBDevice) -> None:
                self.stream_device_alert(dev, "disconnected")
                if on_removal:
                    on_removal(dev)

            self.watcher = USBDeviceWatcher(
                poll_interval_sec=poll_interval,
                use_mock=self.use_mock,
                on_device_arrived=_handle_arrived,
                on_device_removed=_handle_removed,
            )
            self.watcher.start()
            return self.watcher

    def stop_device_watcher(self) -> None:
        """Stop active background USB watcher."""
        with self._lock:
            if self.watcher:
                self.watcher.stop()
                self.watcher = None

    def enforce_device_quarantine(self, device: USBDevice, spoof_score: float, reason: str = "") -> QuarantineRecord:
        """Quarantine a rogue USB devnode according to active defense policy."""
        with self._lock:
            return self.defense_manager.evaluate_and_enforce(device, spoof_score, reason=reason)

    def restore_quarantined_device(self, device_id: str) -> tuple[bool, Optional[str]]:
        """Restore and re-enable a quarantined devnode."""
        with self._lock:
            return self.defense_manager.restore_device(device_id)

    def parse_setupapi_forensics(self, log_path: Optional[Path] = None) -> list[SetupapiDeviceEntry]:
        """Extract first-installation forensic history from Windows setupapi.dev.log."""
        with self._lock:
            return SetupapiForensicParser.parse_file(log_path)

    def get_usb_topology_tree(self) -> dict[str, Any]:
        """Generate hierarchical USB tree ready for interactive dashboard visualization."""
        with self._lock:
            if not self.session.devices:
                self.run_usb_recon()
            return USBTopologyBuilder.build_tree(self.session.devices)

    # -------------------------------------------------------------------------
    # Baseline & Drift
    # -------------------------------------------------------------------------

    def save_baseline_snapshot(self, target_path: Optional[Path] = None) -> Path:
        """Persist a baseline snapshot of currently observed devices and controls."""
        with self._lock:
            out_file = target_path or (self.output_dir / "baseline.json")
            saved = baseline.save_snapshot(self.session, out_file)
            custody.record_artifact(self.session, saved)
            return saved

    def compare_baseline_snapshot(self, baseline_file: Path) -> list[DriftItem]:
        """Compare current state with a saved baseline snapshot."""
        with self._lock:
            snap = baseline.load_snapshot(baseline_file)
            drift = baseline.compare_to_baseline(self.session, snap)
            self.session.drift_items = drift
            return drift

    # -------------------------------------------------------------------------
    # Reporting, Exports & Forensic Custody
    # -------------------------------------------------------------------------

    def generate_all_reports(self) -> dict[str, str]:
        """Generate HTML report, CSV exports, JSON session, and write cryptographic manifest."""
        with self._lock:
            self.output_dir.mkdir(parents=True, exist_ok=True)

            # 1. HTML Report
            html_path = self.output_dir / "portwatch_report.html"
            report.generate_html_report(self.session, html_path)
            custody.record_artifact(self.session, html_path)

            # 2. Executive PDF Report
            pdf_path = self.output_dir / "portwatch_report.pdf"
            try:
                generate_pdf_report(self.session, pdf_path)
                custody.record_artifact(self.session, pdf_path)
            except Exception as exc:
                log.warning("PDF generation failed: %s", exc)
                pdf_path = None

            # 2. JSON Session
            json_path = self.output_dir / "portwatch_session.json"
            json_export.export_json(self.session, json_path)
            custody.record_artifact(self.session, json_path)

            # 3. CSV Exports
            csv_dir = self.output_dir / "csv"
            csv_paths = csv_export.export_all(self.session, csv_dir)
            for cp in csv_paths:
                custody.record_artifact(self.session, cp)

            # 4. Forensic Manifest (SHA-256)
            manifest_path = custody.write_manifest(self.session, self.output_dir)

            # 5. Enforce bounded retention on old report folders and log files
            retention.prune_old_artifacts(
                REPORTS_DIR,
                BASE_DIR / "logs",
                max_keep=50,
                max_age_days=30,
                exclude_dir=self.output_dir,
            )

            return {
                "html_report": str(html_path),
                "pdf_report": str(pdf_path) if pdf_path else "",
                "json_export": str(json_path),
                "csv_directory": str(csv_dir),
                "manifest": str(manifest_path),
            }

    def generate_reports(self, *args, **kwargs) -> dict[str, str]:
        """Convenience alias for generate_all_reports."""
        return self.generate_all_reports(*args, **kwargs)

    def verify_integrity(self) -> list[dict[str, Any]]:
        """Verify SHA-256 integrity hashes for all recorded session artifacts."""
        with self._lock:
            results = custody.verify_all(self.session)
            return [
                {
                    "artifact": r.artifact,
                    "expected_sha256": r.expected_sha256,
                    "actual_sha256": r.actual_sha256,
                    "ok": r.ok,
                    "error": r.error,
                }
                for r in results
            ]
