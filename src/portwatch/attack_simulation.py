"""Attack Simulation (scenario-based, controlled).

Purpose
-------
Support a pre-authorized physical/USB engagement by giving the operator a
structured way to record planned scenarios, the controls each scenario is
meant to test, and the detection outcome -- WITHOUT PortWatch itself
performing any offensive action.

Deliberate scope limits (by design, not oversight)
---------------------------------------------------
This module does not and will not implement: credential harvesting,
persistence mechanisms, AV/EDR evasion, or payloads that act against other
systems. It is a scenario tracker and a thin, explicitly-confirmed wrapper
around a small set of benign, reversible "marker" actions (e.g. writing a
single harmless marker file to a path the operator specifies, so the
engagement can prove execution occurred without any real payload). Every
marker action requires interactive confirmation and is logged.

Prerequisites
-------------
Written, in-scope authorization for the engagement (operator responsibility
-- PortWatch does not and cannot verify this; it only requires confirmation
and records who confirmed it).

Input
-----
Scenario name/description, expected detection boolean, optional marker-file
path for benign proof-of-execution.

Process
-------
1. Operator defines the scenario.
2. Operator explicitly confirms authorization and scope.
3. If requested, PortWatch writes a single benign timestamped marker file
   (plain text, no executable content) to a path chosen by the operator,
   purely so blue-team telemetry/EDR can be checked for detection.
4. Operator records the actual detection outcome (from SIEM/EDR review)
   back into the scenario via record_actual_detection(), which marks it
   VERIFIED_DETECTED or VERIFIED_NOT_DETECTED. A scenario that has not yet
   gone through this step stays VerificationStatus.PENDING and is excluded
   from detection_evaluation's confusion matrix -- its actual_detection
   value is not meaningful until verified.

Output
------
list[DetectionScenario] suitable for detection_evaluation.

Error handling
--------------
Declined confirmation aborts the marker-file step only; the scenario record
is still kept, with verification_status left PENDING until
record_actual_detection() is explicitly called.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .logging_setup import get_logger
from .models import DetectionScenario, RiskLevel, VerificationStatus

log = get_logger()

MARKER_PREFIX = "portwatch_marker_"


@dataclass(frozen=True)
class ScenarioTemplate:
    """Purely declarative scenario metadata -- description, category, risk
    level, and public framework control citations. Contains NO executable
    logic and no device/HID interaction code of any kind; it exists only to
    give an operator a structured starting point for recording what a
    physical/USB/endpoint engagement scenario is meant to test, the same
    way a checklist or a test-case title would.

    expected_detection reflects what a reasonably mature control set
    *should* catch; the operator can override it per engagement/threat
    model when calling build_scenario_from_template.

    control_references cites PUBLIC, non-sensitive framework control IDs
    (CIS Controls v8, NIST SP 800-53 Rev. 5) that the scenario is relevant
    to assessing -- informational traceability only. Citing a control here
    never implies it was confirmed effective; only a verified
    DetectionScenario outcome (see detection_evaluation.py) does that."""

    name: str
    category: str
    description: str
    risk_level: RiskLevel
    expected_detection: bool
    control_references: list[str] = field(default_factory=list)


# Scenario library for physical/USB/endpoint-device control assessments.
# Every entry is declarative data only (name, category, description, risk
# level, control references) -- no execution code, no device emulation, no
# payloads. This is the equivalent of a test-case catalog: it tells the
# operator WHAT to test and WHICH framework controls it maps to; the HOW
# (physically connecting a device, attempting a tailgate) is manual,
# authorized, out-of-band activity the operator performs themselves.
SCENARIO_LIBRARY: dict[str, ScenarioTemplate] = {
    "usb_mass_storage_restriction": ScenarioTemplate(
        name="USB Mass Storage Restriction Validation",
        category="USB / Removable Media",
        description=(
            "Validates whether USB mass-storage restriction policy (Windows Group Policy "
            "RemovableStorageDevices / Deny_Write, or Linux udev rules blocking usb-storage) "
            "is actually enforced when a mass-storage device is connected, and whether the "
            "attempt is logged."
        ),
        risk_level=RiskLevel.MEDIUM,
        expected_detection=True,
        control_references=[
            "CIS Control 10.3 (Disable Autorun and Autoplay for Removable Media)",
            "NIST SP 800-53 Rev.5 MP-7 (Media Use)",
            "NIST SP 800-53 Rev.5 AC-20 (Use of External Systems)",
        ],
    ),
    "autorun_autoplay_policy": ScenarioTemplate(
        name="Autorun/Autoplay Policy Validation",
        category="USB / Removable Media",
        description=(
            "Validates whether Autorun/Autoplay is disabled for all drive types so a removable "
            "device cannot auto-execute content on insertion, and whether policy drift from the "
            "secure baseline would be detected (see baseline.py drift detection)."
        ),
        risk_level=RiskLevel.MEDIUM,
        expected_detection=True,
        control_references=[
            "CIS Control 10.3 (Disable Autorun and Autoplay for Removable Media)",
            "NIST SP 800-53 Rev.5 CM-7 (Least Functionality)",
        ],
    ),
    "unknown_hid_device_detection": ScenarioTemplate(
        name="Unknown HID Device Detection",
        category="Endpoint / HID",
        description=(
            "Audits physical ports and endpoint telemetry for detection of an unrecognized "
            "HID-class device enumeration event (new keyboard/mouse-class device not present "
            "in the asset inventory or allowlist)."
        ),
        risk_level=RiskLevel.MEDIUM,
        expected_detection=True,
        control_references=[
            "CIS Control 1.1 (Establish and Maintain Detailed Enterprise Asset Inventory)",
            "NIST SP 800-53 Rev.5 CM-8 (System Component Inventory)",
            "NIST SP 800-53 Rev.5 SI-4 (System Monitoring)",
        ],
    ),
    "unattended_workstation_device_connection": ScenarioTemplate(
        name="Unattended Workstation Device-Connection Exposure",
        category="Endpoint / HID",
        description=(
            "Assesses whether an unlocked, unattended workstation allows a new device to be "
            "connected and enumerated without triggering screen-lock-adjacent controls or "
            "endpoint alerting."
        ),
        risk_level=RiskLevel.MEDIUM,
        expected_detection=True,
        control_references=[
            "CIS Control 4.3 (Configure Automatic Session Locking on Enterprise Assets)",
            "NIST SP 800-53 Rev.5 AC-11 (Session Lock)",
        ],
    ),
    "physical_access_badge_control": ScenarioTemplate(
        name="Physical Access Badge Control Validation",
        category="Physical Access",
        description=(
            "Validates physical access-control alerting and guard/reception response to an "
            "unauthorized or anomalous badge-based entry attempt into a restricted area."
        ),
        risk_level=RiskLevel.HIGH,
        expected_detection=True,
        control_references=[
            "NIST SP 800-53 Rev.5 PE-3 (Physical Access Control)",
            "NIST SP 800-53 Rev.5 PE-6 (Monitoring Physical Access)",
        ],
    ),
    "endpoint_peripheral_integrity_check": ScenarioTemplate(
        name="Endpoint Peripheral Integrity Check",
        category="Endpoint / HID",
        description=(
            "Assesses whether staff notice and report an unexpected change to a known-good "
            "peripheral (keyboard, mouse, dock) -- a visual/behavioral control rather than a "
            "technical one, so detection here is less certain by nature."
        ),
        risk_level=RiskLevel.LOW,
        expected_detection=False,
        control_references=[
            "NIST SP 800-53 Rev.5 AT-2 (Literacy Training and Awareness)",
            "NIST SP 800-53 Rev.5 PE-3 (Physical Access Control)",
        ],
    ),
}


def list_scenario_templates() -> list[str]:
    return sorted(SCENARIO_LIBRARY.keys())


def describe_scenario_template(template_key: str) -> ScenarioTemplate:
    """Returns the full declarative ScenarioTemplate for inspection (e.g.
    to show category/risk/control references before instantiating it)."""
    if template_key not in SCENARIO_LIBRARY:
        raise KeyError(
            f"Unknown scenario template '{template_key}'. Available: {list_scenario_templates()}"
        )
    return SCENARIO_LIBRARY[template_key]


def build_scenario(
    name: str, description: str, expected_detection: bool, control_references: list[str] | None = None
) -> DetectionScenario:
    """Creates a scenario in PENDING verification state. Its actual_detection
    defaults to False but is NOT meaningful until record_actual_detection()
    is called -- detection_evaluation.evaluate() excludes PENDING scenarios
    from TP/TN/FP/FN rather than treating the default as a verified result."""
    return DetectionScenario(
        name=name,
        description=description,
        expected_detection=expected_detection,
        actual_detection=False,
        verification_status=VerificationStatus.PENDING,
        control_references=list(control_references or []),
    )


def build_scenario_from_template(template_key: str, name: str | None = None) -> DetectionScenario:
    """Instantiate a DetectionScenario from SCENARIO_LIBRARY, carrying over
    its description, expected_detection, and control_references. Raises
    KeyError with the available keys listed if template_key is unknown,
    rather than silently falling back to a default scenario."""
    template = describe_scenario_template(template_key)
    return build_scenario(
        name or template_key, template.description, template.expected_detection, template.control_references
    )


def write_benign_marker(target_dir: Path, scenario_name: str, *, confirmed: bool) -> str | None:
    """Writes a single harmless, human-readable marker file so blue-team
    telemetry can confirm execution took place at a known time/path.
    Refuses to run without explicit confirmation=True from the caller
    (the CLI layer is responsible for obtaining that confirmation from the
    operator interactively)."""
    if not confirmed:
        log.warning("Marker-file write for scenario '%s' skipped: not confirmed.", scenario_name)
        return None

    target_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = "".join(c if c.isalnum() else "_" for c in scenario_name)[:40]
    marker_path = target_dir / f"{MARKER_PREFIX}{safe_name}_{ts}.txt"
    marker_path.write_text(
        "PortWatch benign scenario marker.\n"
        f"Scenario: {scenario_name}\n"
        f"Written: {datetime.now().isoformat(timespec='seconds')}\n"
        "This file contains no executable content and may be safely deleted.\n",
        encoding="utf-8",
    )
    log.info("Marker written for scenario '%s': %s", scenario_name, marker_path)
    return str(marker_path)


def record_actual_detection(scenario: DetectionScenario, detected: bool, evidence: str = "") -> DetectionScenario:
    """Records a verified detection outcome (from SIEM/EDR/analyst review),
    moving the scenario out of PENDING. This is the only way a scenario's
    actual_detection value becomes eligible for detection_evaluation's
    confusion matrix -- calling this is the verification step itself, so it
    should only be called once the outcome has actually been confirmed,
    not as a placeholder."""
    scenario.actual_detection = detected
    scenario.verification_status = (
        VerificationStatus.VERIFIED_DETECTED if detected else VerificationStatus.VERIFIED_NOT_DETECTED
    )
    scenario.evidence = evidence
    return scenario
