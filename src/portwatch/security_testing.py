"""Real Security Testing & Validation Engine.

Replaces simulated test execution with safe, controlled, explicitly-authorized
security validation executed directly against the local endpoint using
PortWatch's real reconnaissance, BadUSB/HID, KeystrokeShield, Exfiltration,
and Security Control Validation modules.

All results are derived from live local endpoint execution and collected
evidence, using four explicit states: PASS, FAIL, NOT TESTED, and ERROR.
"""
from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Optional

from . import (
    canary_and_hunt,
    event_investigation,
    exfiltration_analysis,
    hid_assessment,
    research_defenses,
    security_control_validation,
    usb_recon,
)
from .fingerprint import DeviceFingerprinter
from .keystroke_shield import KeystrokeShield
from .logging_setup import get_logger
from .models import (
    AssessmentSession,
    ControlStatus,
    Finding,
    RiskLevel,
    SecurityTestResult,
    TestExecutionStatus,
    merge_findings,
)

log = get_logger()


@dataclass(frozen=True)
class SecurityTestSpec:
    """Declarative metadata for a safe, non-destructive local validation test."""

    test_id: str
    name: str
    module: str
    category: str
    description: str
    control_references: list[str] = field(default_factory=list)


TEST_CATALOG: dict[str, SecurityTestSpec] = {
    "usb_hid_inventory_audit": SecurityTestSpec(
        test_id="usb_hid_inventory_audit",
        name="USB & HID Local Inventory Audit",
        module="USB/HID Recon",
        category="Hardware Reconnaissance",
        description=(
            "Enumerates real USB/HID devices from the local OS registry/PnP tree, "
            "validates allowlist compliance, and checks active device serials."
        ),
        control_references=["CIS Control 1.1", "NIST SP 800-53 CM-8"],
    ),
    "badusb_hid_heuristic_validation": SecurityTestSpec(
        test_id="badusb_hid_heuristic_validation",
        name="BadUSB & HID Capability Mediation Validation",
        module="BadUSB Detection",
        category="HID & Spoofing",
        description=(
            "Evaluates live enumerated peripherals against programmable MCU signatures, "
            "GoodUSB role-vs-driver mediation, and hardware spoof scoring."
        ),
        control_references=["CIS Control 10.3", "NIST SP 800-53 SI-4"],
    ),
    "keystroke_shield_telemetry_validation": SecurityTestSpec(
        test_id="keystroke_shield_telemetry_validation",
        name="KeystrokeShield & HID-to-Shell Correlation",
        module="KeystrokeShield",
        category="Injection Defense",
        description=(
            "Verifies KeystrokeShield injection thresholds and correlates live HID "
            "devices with local Security/System event logs for shell execution."
        ),
        control_references=["NIST SP 800-53 SI-4", "MITRE ATT&CK T1200"],
    ),
    "exfiltration_channel_validation": SecurityTestSpec(
        test_id="exfiltration_channel_validation",
        name="USB Exfiltration & Covert Channel Validation",
        module="Exfiltration Detection",
        category="Data Loss Prevention",
        description=(
            "Inspects mounted removable drives, recent sensitive file activity, "
            "Deny_Write enforcement, and active RNDIS/CDC Serial covert channels."
        ),
        control_references=["NIST SP 800-53 MP-7", "NIST SP 800-53 AC-20"],
    ),
    "endpoint_security_controls_validation": SecurityTestSpec(
        test_id="endpoint_security_controls_validation",
        name="Endpoint Security Controls Baseline Validation",
        module="Security Validation",
        category="Endpoint Hardening",
        description=(
            "Executes live endpoint policy checks (Autorun, USB Write-Block, "
            "Defender, BitLocker, UAC, SMBv1, RDP NLA, Firewall)."
        ),
        control_references=["CIS Control 4.3", "CIS Control 10.3", "NIST SP 800-53 CM-7"],
    ),
    "canary_tripwire_integrity_validation": SecurityTestSpec(
        test_id="canary_tripwire_integrity_validation",
        name="Canary Tripwire Integrity Verification",
        module="Exfiltration Detection",
        category="Deception & Integrity",
        description=(
            "Performs non-destructive SHA-256 verification of deployed USB honeyfile "
            "tripwires and checks for unauthorized copies on removable volumes."
        ),
        control_references=["NIST SP 800-53 SI-7", "MITRE ATT&CK T1025"],
    ),
}


def build_default_test_matrix() -> list[SecurityTestResult]:
    """Return initial NOT TESTED records for every test in TEST_CATALOG."""
    return [
        SecurityTestResult(
            test_id=spec.test_id,
            name=spec.name,
            module=spec.module,
            category=spec.category,
            description=spec.description,
            status=TestExecutionStatus.NOT_TESTED,
            detection_result="Not executed",
            validation_outcome="Awaiting authorized execution",
            control_references=list(spec.control_references),
        )
        for spec in TEST_CATALOG.values()
    ]


def compute_test_matrix(tests: list[SecurityTestResult]) -> dict[str, Any]:
    """Compute real execution coverage and PASS/FAIL/NOT TESTED/ERROR counts."""
    catalog_total = len(TEST_CATALOG)
    effective = tests if tests else build_default_test_matrix()
    pass_count = sum(1 for t in effective if t.status == TestExecutionStatus.PASS)
    fail_count = sum(1 for t in effective if t.status == TestExecutionStatus.FAIL)
    not_tested_count = sum(1 for t in effective if t.status == TestExecutionStatus.NOT_TESTED)
    error_count = sum(1 for t in effective if t.status == TestExecutionStatus.ERROR)
    executed_count = pass_count + fail_count + error_count
    total = max(len(effective), catalog_total)
    decided = pass_count + fail_count
    return {
        "total_tests": total,
        "executed_count": executed_count,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "not_tested_count": not_tested_count,
        "error_count": error_count,
        "coverage_pct": round((executed_count / total) * 100.0, 1) if total else 0.0,
        "pass_rate_pct": round((pass_count / decided) * 100.0, 1) if decided else None,
    }


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _run_usb_hid_audit(session: AssessmentSession, allowlist: Optional[list[str]]) -> SecurityTestResult:
    spec = TEST_CATALOG["usb_hid_inventory_audit"]
    t0 = time.perf_counter()
    devices = usb_recon.enumerate_usb_devices(allowlist or None, use_mock=False)
    session.devices = devices

    active = [d for d in devices if (d.status or "").strip().upper() == "OK" or str(d.status) == "Present"]
    unallowlisted = [d for d in active if d.allowlist_match is False]
    no_serial_hid = [d for d in active if d.is_hid and not d.has_stable_serial]

    evidence = [
        f"Enumerated {len(devices)} total USB/HID entries ({len(active)} active on endpoint).",
        f"Unallowlisted active devices: {len(unallowlisted)}.",
        f"Active HID devices without stable serial: {len(no_serial_hid)}.",
        "Verify: Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -match 'USB|HID'} | Select-Object Status,Class,FriendlyName,InstanceId",
    ]
    for d in (unallowlisted or active)[:5]:
        evidence.append(f"Device: {d.friendly_name} [{d.vendor_id or '????'}:{d.product_id or '????'}] ({d.device_id})")

    has_issue = bool(unallowlisted)
    status = TestExecutionStatus.FAIL if has_issue else TestExecutionStatus.PASS
    return SecurityTestResult(
        test_id=spec.test_id,
        name=spec.name,
        module=spec.module,
        category=spec.category,
        description=spec.description,
        status=status,
        detection_result=f"{len(unallowlisted)} unallowlisted active device(s) across {len(devices)} enumerated",
        validation_outcome="Allowlist violation detected" if has_issue else "Inventory & allowlist validated",
        evidence=evidence,
        findings_count=len(unallowlisted),
        control_references=list(spec.control_references),
        executed_at=_now_iso(),
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


def _run_badusb_validation(
    session: AssessmentSession,
    allowlist: Optional[list[str]],
) -> tuple[SecurityTestResult, list[Finding]]:
    spec = TEST_CATALOG["badusb_hid_heuristic_validation"]
    t0 = time.perf_counter()
    if not session.devices:
        session.devices = usb_recon.enumerate_usb_devices(allowlist or None, use_mock=False)

    hid_findings = hid_assessment.assess_hid_devices(session.devices)
    goodusb_findings = research_defenses.evaluate_goodusb_expectation(session.devices)
    spoof_hits = [
        (d, DeviceFingerprinter.fingerprint(d))
        for d in session.devices
        if (d.status or "").strip().upper() == "OK" or str(d.status) == "Present"
    ]
    high_spoof = [(d, fp) for d, fp in spoof_hits if fp.spoof_score >= 0.5]

    all_findings = hid_findings + goodusb_findings
    high_or_med = [f for f in all_findings if f.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)]
    failed = bool(high_or_med or high_spoof)

    evidence = [
        f"Evaluated {len(session.devices)} device(s) with BadUSB heuristics, GoodUSB mediation, and spoofing checks.",
        f"HID/GoodUSB findings: {len(all_findings)} ({len(high_or_med)} Medium+).",
        f"High spoof-score (>=0.5) active devices: {len(high_spoof)}.",
        "Verify: Get-PnpDevice -Class Keyboard,HIDClass -PresentOnly | Format-List FriendlyName,InstanceId,Service",
    ]
    for f in all_findings[:4]:
        evidence.append(f"[{f.finding_id}] {f.risk_level.value}: {f.title}")

    return (
        SecurityTestResult(
            test_id=spec.test_id,
            name=spec.name,
            module=spec.module,
            category=spec.category,
            description=spec.description,
            status=TestExecutionStatus.FAIL if failed else TestExecutionStatus.PASS,
            detection_result=f"{len(all_findings)} BadUSB/GoodUSB indicator(s), {len(high_spoof)} spoof alert(s)",
            validation_outcome="Potential BadUSB/spoofing indicator(s) found" if failed else "No BadUSB indicators detected",
            evidence=evidence,
            findings_count=len(all_findings),
            finding_ids=[f.finding_id for f in all_findings],
            control_references=list(spec.control_references),
            executed_at=_now_iso(),
            duration_ms=int((time.perf_counter() - t0) * 1000),
        ),
        all_findings,
    )


def _run_keystroke_shield_validation(
    session: AssessmentSession,
    allowlist: Optional[list[str]],
) -> tuple[SecurityTestResult, list[Finding]]:
    spec = TEST_CATALOG["keystroke_shield_telemetry_validation"]
    t0 = time.perf_counter()
    if not session.devices:
        session.devices = usb_recon.enumerate_usb_devices(allowlist or None, use_mock=False)

    # 1. Live HID-to-shell temporal correlation against real local Event Log
    ev_res = event_investigation.query_events(log_name="Security", max_records=100, use_mock=False)
    if not ev_res.accessible or not ev_res.events:
        ev_res = event_investigation.query_events(log_name="System", max_records=100, use_mock=False)

    shell_events: list[dict[str, Any]] = []
    for ev in ev_res.events:
        msg_low = (ev.message or "").lower()
        matched_proc = next(
            (p for p in ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe") if p in msg_low),
            "",
        )
        if matched_proc:
            shell_events.append({"process_name": matched_proc, "timestamp": ev.time_created})

    corr_findings = research_defenses.correlate_hid_shell_window(session.devices, shell_events)

    # 2. Verify KeystrokeShield detector logic: burst (6000 KPM), paced injection (CV < 0.15), and human baseline (no FP)
    triggered: list[bool] = []
    shield = KeystrokeShield(on_injection_detected=lambda _m: triggered.append(True))
    base_ts = 1000.0
    burst_m = None
    for i in range(12):
        burst_m = shield.register_keystroke(base_ts + i * 0.01)  # 10ms -> 6000 KPM

    paced_shield = KeystrokeShield()
    paced_m = None
    for i in range(14):
        paced_m = paced_shield.register_keystroke(base_ts + i * 0.12)  # 13 intervals @ 120ms -> 500 KPM, CV=0.0

    human_shield = KeystrokeShield()
    human_ts = base_ts
    human_m = None
    for gap_ms in (85, 160, 110, 240, 95, 185, 130, 210, 90, 175):
        human_ts += gap_ms / 1000.0
        human_m = human_shield.register_keystroke(human_ts)

    detector_ok = bool(
        burst_m and burst_m.is_injection_attack and len(triggered) == 1
        and paced_m and paced_m.is_paced_injection
        and human_m and not human_m.is_injection_attack
    )

    evidence = [
        f"Event log queried ({'accessible' if ev_res.accessible else 'restricted'}): {len(ev_res.events)} event(s) inspected.",
        f"Live HID-to-shell correlations detected: {len(corr_findings)}.",
        (
            f"KeystrokeShield pipeline check: {'OPERATIONAL' if detector_ok else 'FAILED'} "
            f"(burst={burst_m.current_kpm if burst_m else 0} KPM, paced_cv={paced_m.cv if paced_m else 0}, "
            f"human_fp={human_m.is_injection_attack if human_m else 'err'})."
        ),
        "Verify: Get-WinEvent -LogName Security -MaxEvents 100 | Where-Object {$_.Id -in 4688,4663} | Select-Object -First 10 TimeCreated,Id,Message",
    ]
    if not ev_res.accessible and ev_res.error:
        evidence.append(f"Event log note: {ev_res.error}")

    if not detector_ok:
        status = TestExecutionStatus.ERROR
        outcome = "KeystrokeShield detector pipeline failed self-check"
    elif corr_findings:
        status = TestExecutionStatus.FAIL
        outcome = "Suspicious HID-to-shell correlation detected on endpoint"
    else:
        status = TestExecutionStatus.PASS
        outcome = "KeystrokeShield active; 0 HID-to-shell injections observed"

    return (
        SecurityTestResult(
            test_id=spec.test_id,
            name=spec.name,
            module=spec.module,
            category=spec.category,
            description=spec.description,
            status=status,
            detection_result=f"{len(corr_findings)} HID-to-shell correlation(s); detector={'OK' if detector_ok else 'ERR'}",
            validation_outcome=outcome,
            evidence=evidence,
            findings_count=len(corr_findings),
            finding_ids=[f.finding_id for f in corr_findings],
            control_references=list(spec.control_references),
            executed_at=_now_iso(),
            duration_ms=int((time.perf_counter() - t0) * 1000),
            error_detail="" if detector_ok else "KeystrokeShield failed to classify superhuman interval",
        ),
        corr_findings,
    )


def _run_exfiltration_validation(
    session: AssessmentSession,
    allowlist: Optional[list[str]],
) -> tuple[SecurityTestResult, list[Finding]]:
    spec = TEST_CATALOG["exfiltration_channel_validation"]
    t0 = time.perf_counter()
    if not session.devices:
        session.devices = usb_recon.enumerate_usb_devices(allowlist or None, use_mock=False)
    if not session.control_checks:
        session.control_checks = security_control_validation.run_all_checks()

    exfil_findings = exfiltration_analysis.analyze_suspicious_exfiltration(
        session.devices,
        session.control_checks,
        recent_minutes=60,
        use_mock=False,
    )
    failed = len(exfil_findings) > 0
    evidence = [
        f"Checked {len(session.devices)} device(s) and mounted removable volumes against Deny_Write policy.",
        f"Exfiltration / covert channel findings: {len(exfil_findings)}.",
        "Verify: Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=2\" | Select-Object DeviceID,VolumeName,Size,FreeSpace",
    ]
    for f in exfil_findings[:4]:
        evidence.append(f"[{f.finding_id}] {f.risk_level.value}: {f.title}")

    return (
        SecurityTestResult(
            test_id=spec.test_id,
            name=spec.name,
            module=spec.module,
            category=spec.category,
            description=spec.description,
            status=TestExecutionStatus.FAIL if failed else TestExecutionStatus.PASS,
            detection_result=f"{len(exfil_findings)} exfiltration/covert-channel finding(s)",
            validation_outcome="Exfiltration exposure or covert channel found" if failed else "No unauthorized exfiltration channels active",
            evidence=evidence,
            findings_count=len(exfil_findings),
            finding_ids=[f.finding_id for f in exfil_findings],
            control_references=list(spec.control_references),
            executed_at=_now_iso(),
            duration_ms=int((time.perf_counter() - t0) * 1000),
        ),
        exfil_findings,
    )


def _run_controls_validation(session: AssessmentSession) -> SecurityTestResult:
    spec = TEST_CATALOG["endpoint_security_controls_validation"]
    t0 = time.perf_counter()
    controls = security_control_validation.run_all_checks()
    session.control_checks = controls

    passed = [c for c in controls if c.status == ControlStatus.PASS]
    failed = [c for c in controls if c.status == ControlStatus.FAIL]
    unknown = [c for c in controls if c.status in (ControlStatus.UNKNOWN, ControlStatus.NOT_APPLICABLE)]

    evidence = [
        f"Executed {len(controls)} endpoint control checks: {len(passed)} compliant, {len(failed)} non-compliant, {len(unknown)} unknown/N/A.",
    ]
    for c in failed[:5]:
        evidence.append(f"Non-compliant: {c.control_name} (observed={c.observed_state}, expected={c.expected_state})")

    if len(controls) == 0:
        status = TestExecutionStatus.ERROR
        outcome = "Unable to verify endpoint security controls"
    elif len(passed) == 0 and len(failed) == 0:
        if sys.platform != "win32":
            status = TestExecutionStatus.NOT_TESTED
            outcome = "Not tested (Windows endpoint controls require Windows OS)"
        else:
            status = TestExecutionStatus.ERROR
            outcome = "Unable to verify endpoint security controls"
    elif failed:
        status = TestExecutionStatus.FAIL
        outcome = f"{len(failed)} security control(s) non-compliant"
    else:
        status = TestExecutionStatus.PASS
        outcome = f"All {len(passed)} verifiable security controls compliant"

    return SecurityTestResult(
        test_id=spec.test_id,
        name=spec.name,
        module=spec.module,
        category=spec.category,
        description=spec.description,
        status=status,
        detection_result=f"{len(passed)} compliant / {len(failed)} non-compliant / {len(unknown)} unknown",
        validation_outcome=outcome,
        evidence=evidence,
        findings_count=len(failed),
        control_references=list(spec.control_references),
        executed_at=_now_iso(),
        duration_ms=int((time.perf_counter() - t0) * 1000),
        error_detail="No verifiable controls returned" if status == TestExecutionStatus.ERROR else "",
    )


def _run_canary_validation(canary_records: Optional[list[dict[str, Any]]] = None) -> tuple[SecurityTestResult, list[Finding]]:
    spec = TEST_CATALOG["canary_tripwire_integrity_validation"]
    t0 = time.perf_counter()
    tripwires = list(canary_records or [])
    if not tripwires:
        return (
            SecurityTestResult(
                test_id=spec.test_id,
                name=spec.name,
                module=spec.module,
                category=spec.category,
                description=spec.description,
                status=TestExecutionStatus.NOT_TESTED,
                detection_result="0 tripwires deployed",
                validation_outcome="Not tested (deploy a canary tripwire first to enable integrity checks)",
                evidence=["No canary tripwire files are currently deployed on this endpoint."],
                control_references=list(spec.control_references),
                executed_at=_now_iso(),
                duration_ms=int((time.perf_counter() - t0) * 1000),
            ),
            [],
        )

    findings: list[Finding] = []
    for rec in tripwires:
        findings.extend(canary_and_hunt.check_usb_canary_tripwire(rec, use_mock=False))
    failed = len(findings) > 0
    evidence = [f"Verified {len(tripwires)} deployed canary tripwire(s); {len(findings)} alert(s)."]
    for f in findings[:4]:
        evidence.append(f"[{f.finding_id}] {f.risk_level.value}: {f.title}")

    return (
        SecurityTestResult(
            test_id=spec.test_id,
            name=spec.name,
            module=spec.module,
            category=spec.category,
            description=spec.description,
            status=TestExecutionStatus.FAIL if failed else TestExecutionStatus.PASS,
            detection_result=f"{len(tripwires)} tripwire(s) checked; {len(findings)} tamper/copy alert(s)",
            validation_outcome="Canary tripwire triggered" if failed else "All deployed canary tripwires intact",
            evidence=evidence,
            findings_count=len(findings),
            finding_ids=[f.finding_id for f in findings],
            control_references=list(spec.control_references),
            executed_at=_now_iso(),
            duration_ms=int((time.perf_counter() - t0) * 1000),
        ),
        findings,
    )


def execute_security_tests(
    session: AssessmentSession,
    *,
    authorized: bool,
    authorized_by: str = "",
    test_ids: Optional[list[str]] = None,
    allowlist: Optional[list[str]] = None,
    canary_records: Optional[list[dict[str, Any]]] = None,
) -> list[SecurityTestResult]:
    """Run selected real local security validation tests with explicit authorization.

    Refuses execution if `authorized` is not True. Preserves existing results for
    tests not included in `test_ids` (defaulting unrun tests to NOT TESTED).
    """
    if not authorized:
        raise PermissionError(
            "Explicit authorization is required before running local security validation tests."
        )

    selected = set(test_ids) if test_ids else set(TEST_CATALOG.keys())
    unknown_ids = sorted(selected - set(TEST_CATALOG.keys()))
    if unknown_ids:
        raise ValueError(f"Unknown security test ID(s): {', '.join(unknown_ids)}")

    existing_map = {t.test_id: t for t in session.security_tests}
    results_map: dict[str, SecurityTestResult] = {}
    for tid in TEST_CATALOG:
        results_map[tid] = existing_map.get(tid) or build_default_test_matrix()[list(TEST_CATALOG.keys()).index(tid)]

    runners: dict[str, Callable[[], tuple[SecurityTestResult, list[Finding]]]] = {
        "usb_hid_inventory_audit": lambda: (_run_usb_hid_audit(session, allowlist), []),
        "badusb_hid_heuristic_validation": lambda: _run_badusb_validation(session, allowlist),
        "keystroke_shield_telemetry_validation": lambda: _run_keystroke_shield_validation(session, allowlist),
        "exfiltration_channel_validation": lambda: _run_exfiltration_validation(session, allowlist),
        "endpoint_security_controls_validation": lambda: (_run_controls_validation(session), []),
        "canary_tripwire_integrity_validation": lambda: _run_canary_validation(canary_records),
    }

    for tid in TEST_CATALOG:
        if tid not in selected:
            continue
        spec = TEST_CATALOG[tid]
        try:
            res, new_findings = runners[tid]()
            res.authorized = True
            res.authorized_by = authorized_by.strip() or session.operator
            if new_findings:
                merge_findings(session.findings, new_findings)
            results_map[tid] = res
        except Exception as exc:
            log.error("Security test '%s' errored: %s", tid, exc, exc_info=True)
            results_map[tid] = SecurityTestResult(
                test_id=spec.test_id,
                name=spec.name,
                module=spec.module,
                category=spec.category,
                description=spec.description,
                status=TestExecutionStatus.ERROR,
                detection_result="Execution error",
                validation_outcome="Test execution failed with error",
                evidence=[f"Error: {exc}"],
                control_references=list(spec.control_references),
                authorized=True,
                authorized_by=authorized_by.strip() or session.operator,
                executed_at=_now_iso(),
                error_detail=str(exc),
            )

    ordered = [results_map[tid] for tid in TEST_CATALOG]
    session.security_tests = ordered
    method_desc = "Authorized real endpoint Security Testing & Validation (USB/HID, BadUSB, KeystrokeShield, Exfiltration, Controls)"
    if method_desc not in session.methods_used:
        session.methods_used.append(method_desc)
    return ordered
