"""Shared data structures used across PortWatch modules.

Keeping these as plain dataclasses (rather than ORM/heavier models) avoids
unnecessary dependencies while giving every module a consistent, typed
contract for devices, findings, events, and evaluation results.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


def _new_finding_id() -> str:
    """Short, stable-format unique ID for a Finding (e.g. 'F-3a9c1e2b'),
    so a finding can be referenced unambiguously in a report, ticket, or
    follow-up conversation without relying on title text matching."""
    return f"F-{uuid.uuid4().hex[:8]}"


class RiskLevel(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class ConfidenceLevel(str, Enum):
    """How much evidence backs a finding. PortWatch never reports a risk
    level without stating the confidence/evidence behind it."""

    CONFIRMED = "Confirmed (direct evidence)"
    LIKELY = "Likely (strong indirect evidence)"
    POSSIBLE = "Possible (weak/partial evidence)"


class FindingType(str, Enum):
    """Distinguishes what KIND of claim a Finding is making, so a reader
    (or a downstream ticketing system) never mistakes an observation for a
    confirmed, exploitable vulnerability. PortWatch never performs
    exploitation or automated vulnerability verification -- every Finding
    it produces falls into one of the first two categories; VERIFIED_
    VULNERABILITY exists in the model for completeness/forward-compat but
    is not currently assigned by any PortWatch module."""

    CONFIGURATION = "Configuration Finding"  # a setting observed to differ from an expected baseline
    INDICATOR = "Indicator (Not a Confirmed Vulnerability)"  # a heuristic signal (e.g. HID device characteristics) requiring analyst judgement
    VERIFIED_VULNERABILITY = "Verified Vulnerability"  # reserved: not produced by any current PortWatch module


class ValidationStatus(str, Enum):
    """Whether a Finding's claim has been manually corroborated beyond the
    automated check that produced it -- separate from ConfidenceLevel
    (which describes the strength of the automated evidence itself)."""

    UNVALIDATED = "Unvalidated (automated check only)"
    ANALYST_REVIEWED = "Analyst Reviewed"
    CONFIRMED_ONSITE = "Confirmed On-site/Hands-on"


class DeviceStatus(str, Enum):
    """Live/historical state of a USB/HID registry entry, determined from the
    Windows Plug-and-Play Configuration Manager (CM_Locate_DevNodeW) when
    available -- NOT merely from the presence of a registry subkey, which
    exists for both currently-connected and long-disconnected devices and
    is not a reliable presence signal on its own."""

    PRESENT = "Present"  # confirmed live in the current device tree (CM_Locate_DevNodeW succeeded)
    HISTORICAL = "Historical"  # registry entry exists but CM_Locate_DevNodeW found no live devnode
    UNKNOWN = "Unknown"  # presence could not be determined (non-Windows, API unavailable, or query failed)


class ControlStatus(str, Enum):
    """Formal four-state result of a security control check. This is
    distinct from (and more precise than) a plain pass/fail boolean:

        PASS            -- observed state matches the expected baseline
        FAIL            -- observed state is CONFIRMED to differ from the
                            expected baseline (a real, verified gap)
        UNKNOWN         -- the check could not be completed (query failed,
                            access denied, dependency unavailable) -- NEVER
                            treated as a violation
        NOT_APPLICABLE  -- the check completed, but the control's
                            precondition does not hold on this system (e.g.
                            RDP NLA when RDP itself is not configured), so
                            PASS/FAIL would not be a meaningful verdict

    UNKNOWN and NOT_APPLICABLE are both distinct from a confirmed FAIL and
    must never be reported, counted, or summarized as one. They are ALSO
    distinct from each other: UNKNOWN means "we don't know", NOT_APPLICABLE
    means "we know, and the question doesn't apply here." Conflating the
    two would misrepresent an inapplicable control as an inconclusive one,
    or vice versa."""

    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class USBDevice:
    device_id: str
    vendor_id: str | None
    product_id: str | None
    friendly_name: str | None
    manufacturer: str | None
    serial_number: str | None
    device_class: str | None = None
    first_connected: str | None = None
    last_connected: str | None = None
    is_hid: bool = False
    status: str = DeviceStatus.UNKNOWN.value
    # True only when serial_number is believed to be a persistent, vendor-
    # assigned hardware serial (no '&' and not a Windows-generated instance
    # suffix). When False, serial_number may still hold the raw Windows
    # instance-id tail (kept for traceability/dedup) but must not be treated
    # as a stable hardware identity.
    has_stable_serial: bool = False
    # The Windows driver service name bound to this device node (registry
    # "Service" value, e.g. "USBSTOR", "HidUsb", "usbaudio", "usbccgp").
    # This is the authoritative, low-noise way to tell what KIND of
    # interface a device node actually is -- used by hid_assessment to
    # avoid mislabeling an arbitrary non-HID interface (audio, video,
    # printer, card reader) as "mass storage" just because it isn't HID.
    driver_service: str | None = None
    allowlist_match: bool | None = None  # None = no allowlist configured
    raw: dict[str, Any] = field(default_factory=dict)
    registry_path: str = ""
    verify_command: str = ""

    @property
    def device_name(self) -> str:
        return self.friendly_name or ""

    @property
    def description(self) -> str:
        return self.friendly_name or self.device_class or ""


@dataclass
class Finding:
    module: str
    title: str
    description: str
    risk_level: RiskLevel
    confidence: ConfidenceLevel
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    mitre_techniques: list[str] = field(default_factory=list)
    affected_object: str | None = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    # Unique, stable identifier so a finding can be referenced in a ticket,
    # follow-up, or report cross-reference without relying on title text.
    finding_id: str = field(default_factory=_new_finding_id)
    # What kind of claim this is -- see FindingType. Defaults to
    # CONFIGURATION; modules that produce heuristic/indicator-based findings
    # (hid_assessment) explicitly set INDICATOR instead.
    finding_type: FindingType = FindingType.CONFIGURATION
    # The explicit pass/fail criterion the module checked against (e.g.
    # "NoDriveTypeAutoRun == 0xFF" or "VID/PID absent from allowlist and
    # matches a known HID-risk pattern"). Distinct from `description`,
    # which explains the finding in prose; this is the literal criterion.
    assessment_criteria: str = ""
    # Where the observed data came from (e.g. "Windows Registry:
    # HKLM\\...\\Explorer", "HKLM\\SYSTEM\\...\\Enum\\USB", "PowerShell:
    # Get-MpComputerStatus"). Lets a reader judge how authoritative the
    # evidence is without re-deriving it from the module's source code.
    data_source: str = ""
    # Plain-language statement of what could go wrong if this finding is
    # not addressed. Distinct from `recommendation` (what to do about it).
    potential_impact: str = ""
    validation_status: ValidationStatus = ValidationStatus.UNVALIDATED
    verify_command: str = ""


@dataclass
class EventRecord:
    event_id: int
    log_name: str
    source: str
    level: str
    time_created: str
    message: str
    computer: str | None = None
    user: str | None = None
    raw_xml: str | None = None


@dataclass
class EventQueryResult:
    """Return type of event_investigation.query_events(). Separates "the
    query ran and legitimately found nothing" from "the query could not be
    performed at all" (access denied, log missing, API unavailable) -- an
    empty events list alone cannot carry that distinction."""

    events: list[EventRecord] = field(default_factory=list)
    accessible: bool = True
    error: str | None = None  # human-readable reason when accessible is False


@dataclass
class ControlCheckResult:
    """compliant uses tri-state semantics, NOT a plain pass/fail bool:
        True  -> Compliant (observed state matches the expected baseline)
        False -> Non-compliant (observed state confirmed to differ)
        None  -> Unknown OR Not Applicable -- see `status` for which

    `compliant` is kept for backward compatibility with existing report/
    CSV/JSON/baseline code that already branches on True/False/None. The
    newer, more precise `status` field (ControlStatus: PASS/FAIL/UNKNOWN/
    NOT_APPLICABLE) additionally distinguishes "could not determine"
    (UNKNOWN) from "the check's precondition doesn't hold here, so pass/
    fail isn't a meaningful verdict" (NOT_APPLICABLE) -- both map to
    compliant=None, but they mean different things and must be reported
    distinctly (see status_label). If a caller does not pass `status`
    explicitly, it is derived from `compliant` in __post_init__ (True->
    PASS, False->FAIL, None->UNKNOWN) -- so any such caller, including
    older code, never silently gets a wrong NOT_APPLICABLE.

    Every consumer of this field must branch on all states; collapsing
    UNKNOWN/NOT_APPLICABLE into "non-compliant" misrepresents an inability
    to check (or an inapplicable check) as a confirmed policy violation."""

    control_name: str
    category: str
    expected_state: str
    observed_state: str
    compliant: bool | None
    risk_level: RiskLevel
    evidence: str = ""
    recommendation: str = ""
    status: ControlStatus | None = None  # set explicitly by callers who need UNKNOWN vs NOT_APPLICABLE distinguished
    data_source: str = ""
    verify_command: str = ""
    explanation: str = ""

    def __post_init__(self) -> None:
        if self.status is None:
            if self.compliant is True:
                self.status = ControlStatus.PASS
            elif self.compliant is False:
                self.status = ControlStatus.FAIL
            else:
                self.status = ControlStatus.UNKNOWN

    @property
    def status_label(self) -> str:
        return {
            ControlStatus.PASS: "Compliant",
            ControlStatus.FAIL: "Non-compliant",
            ControlStatus.UNKNOWN: "Unknown",
            ControlStatus.NOT_APPLICABLE: "Not Applicable",
        }[self.status]


class VerificationStatus(str, Enum):
    """Whether a detection scenario's actual outcome has been confirmed by
    an analyst/SIEM review. Only VERIFIED_* scenarios may contribute to
    TP/TN/FP/FN and derived metrics -- a PENDING scenario's actual_detection
    value is not meaningful and must be excluded, not defaulted to False."""

    PENDING = "Pending verification"
    VERIFIED_DETECTED = "Verified: detected"
    VERIFIED_NOT_DETECTED = "Verified: not detected"


class TestExecutionStatus(str, Enum):
    """Real security test execution status for Security Testing & Validation."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_TESTED = "NOT TESTED"
    ERROR = "ERROR"


@dataclass
class SecurityTestResult:
    """Outcome of a single real, authorized local endpoint security validation test."""

    test_id: str
    name: str
    module: str
    category: str
    description: str
    status: TestExecutionStatus = TestExecutionStatus.NOT_TESTED
    detection_result: str = "Not executed"
    validation_outcome: str = "Awaiting authorized execution"
    evidence: list[str] = field(default_factory=list)
    findings_count: int = 0
    finding_ids: list[str] = field(default_factory=list)
    control_references: list[str] = field(default_factory=list)
    authorized: bool = False
    authorized_by: str = ""
    executed_at: str = ""
    duration_ms: int = 0
    error_detail: str = ""


@dataclass
class DetectionScenario:
    name: str
    description: str
    expected_detection: bool  # ground truth: should a control/SOC have detected this?
    actual_detection: bool = False  # meaningful ONLY when verification_status != PENDING
    verification_status: VerificationStatus = VerificationStatus.PENDING
    evidence: str = ""
    # Public framework control citations this scenario exercises, e.g.
    # "CIS Control 10.3", "NIST SP 800-53 Rev.5 MP-7". Purely informational
    # metadata for report/audit traceability -- never used to imply the
    # control was confirmed effective; that still comes only from a
    # verified detection outcome.
    control_references: list[str] = field(default_factory=list)


@dataclass
class DetectionMetrics:
    true_positive: int
    true_negative: int
    false_positive: int
    false_negative: int
    # Scenarios present but excluded from the confusion matrix because they
    # were never verified (VerificationStatus.PENDING). Metrics below are
    # computed ONLY from verified scenarios; this count makes that visible
    # rather than silently shrinking the sample.
    excluded_pending: int = 0

    @property
    def verified_total(self) -> int:
        return self.true_positive + self.true_negative + self.false_positive + self.false_negative

    @property
    def precision(self) -> float | None:
        denom = self.true_positive + self.false_positive
        return round(self.true_positive / denom, 4) if denom else None

    @property
    def recall(self) -> float | None:
        denom = self.true_positive + self.false_negative
        return round(self.true_positive / denom, 4) if denom else None

    @property
    def accuracy(self) -> float | None:
        total = self.true_positive + self.true_negative + self.false_positive + self.false_negative
        correct = self.true_positive + self.true_negative
        return round(correct / total, 4) if total else None

    @property
    def f1_score(self) -> float | None:
        p, r = self.precision, self.recall
        if not p or not r or (p + r) == 0:
            return None
        return round(2 * p * r / (p + r), 4)


@dataclass
class CorrelationResult:
    """Outcome of attempting to corroborate one Finding against an
    independent evidence source (currently: Windows Event Log records).
    Produced by correlation.py.

    `attempted` is False when correlation could not be attempted at all
    (e.g. the relevant Event Log was inaccessible) -- this is explicitly
    distinct from `corroborated=False` (correlation WAS attempted and
    found no matching event). Collapsing the two would misrepresent an
    inability to check as a clean result, the same failure mode this
    project has repeatedly guarded against in other modules."""

    finding_id: str
    attempted: bool
    corroborated: bool
    matched_event_ids: list[int] = field(default_factory=list)
    note: str = ""


@dataclass
class CustodyEntry:
    """One chain-of-custody record: what was produced, when, and its hash,
    so a report/export can later be verified as unmodified.

    The hash proves the artifact's CONTENT matches the recorded value at the
    time it was computed -- it says nothing about who produced the file or
    the authenticity/trustworthiness of the underlying assessment data. This
    distinction is restated wherever custody information is displayed."""

    artifact: str
    sha256: str
    recorded_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    app_version: str | None = None


@dataclass
class DriftItem:
    """One detected difference between a baseline snapshot and the current
    run, produced by the baseline module.

    change_type is one of:
      "added"           - device present now, absent from baseline
      "removed"         - device in baseline, absent now
      "changed"         - a control's compliant state CONFIRMED to differ
                           (both baseline and current are True/False, and differ)
      "status_unknown"  - a control's compliant state could not be compared
                           with confidence because the baseline and/or the
                           current result is Unknown (None) -- NEVER reported
                           as a confirmed configuration change
      "control_added"   - a control appears now that was absent from baseline
      "control_removed" - a control in baseline was not checked this run
    """

    category: str  # "device" | "control"
    change_type: str
    identifier: str
    detail: str
    risk_level: RiskLevel = RiskLevel.INFO
    # Explicit before/after values, when the drift is a value comparison
    # (control status changes). Left empty ("") for device add/remove,
    # where there is no single "value" to compare -- the device's presence
    # itself is the signal, already captured by change_type/identifier.
    old_value: str = ""
    new_value: str = ""
    observed_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    # What produced the compared values (e.g. "security_control_validation:
    # registry + PowerShell", "usb_recon: registry Enum\\USB,HID"), so a
    # reader can judge how authoritative the drift is without re-deriving
    # it from source.
    data_source: str = ""


_RISK_RANK = {
    RiskLevel.INFO: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}
_CONF_RANK = {
    ConfidenceLevel.POSSIBLE: 0,
    ConfidenceLevel.LIKELY: 1,
    ConfidenceLevel.CONFIRMED: 2,
}


def finding_dedup_key(f: Finding) -> tuple[str, str, str]:
    """Stable semantic identity for a Finding so repeated scans never create duplicates."""
    return (
        (f.module or "").strip().lower(),
        (f.title or "").strip().lower(),
        (f.affected_object or "").strip().upper(),
    )


def merge_findings(existing: list[Finding], incoming: list[Finding]) -> list[Finding]:
    """Merge incoming findings into `existing` without duplicates.

    If a finding with the same (module, title, affected_object) already exists,
    merge new evidence and upgrade risk/confidence if the new scan has stronger
    corroboration. Returns only the newly appended Finding objects.
    """
    index: dict[tuple[str, str, str], Finding] = {finding_dedup_key(f): f for f in existing}
    added: list[Finding] = []
    for inc in incoming:
        key = finding_dedup_key(inc)
        cur = index.get(key)
        if cur is None:
            existing.append(inc)
            index[key] = inc
            added.append(inc)
            continue

        if _RISK_RANK.get(inc.risk_level, 0) > _RISK_RANK.get(cur.risk_level, 0):
            cur.risk_level = inc.risk_level
        if _CONF_RANK.get(inc.confidence, 0) > _CONF_RANK.get(cur.confidence, 0):
            cur.confidence = inc.confidence
        for ev in inc.evidence:
            if ev not in cur.evidence:
                cur.evidence.append(ev)
        if inc.description and len(inc.description) > len(cur.description):
            cur.description = inc.description
        if inc.verify_command and not cur.verify_command:
            cur.verify_command = inc.verify_command
        cur.timestamp = inc.timestamp
    return added


@dataclass
class AssessmentSession:
    """Accumulates results across modules for a single run, for reporting."""

    started_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    operator: str = "Unknown"
    engagement_name: str = "Unnamed Engagement"
    authorization_reference: str = ""  # e.g. SOW/ROE number -- operator-supplied, never verified by PortWatch
    system_info: dict[str, str] = field(default_factory=dict)
    devices: list[USBDevice] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    events: list[EventRecord] = field(default_factory=list)
    control_checks: list[ControlCheckResult] = field(default_factory=list)
    detection_scenarios: list[DetectionScenario] = field(default_factory=list)
    security_tests: list[SecurityTestResult] = field(default_factory=list)
    drift_items: list[DriftItem] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    methods_used: list[str] = field(default_factory=list)
    custody_log: list[CustodyEntry] = field(default_factory=list)
    # Human-readable reasons an Event Log query could not be completed
    # (access denied, log missing, API unavailable) -- distinct from an
    # empty events list, which can also mean "queried successfully, found
    # nothing in range." Populated by the menu layer from EventQueryResult.
    event_access_issues: list[str] = field(default_factory=list)
    correlation_results: list[CorrelationResult] = field(default_factory=list)
