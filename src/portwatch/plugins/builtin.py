"""Built-in plugins wrapping PortWatch core modules."""
from __future__ import annotations

from typing import Any, Optional

from .base import BaseAssessmentPlugin
from .registry import registry
from .. import event_investigation, hid_assessment, security_control_validation, usb_recon
from ..models import AssessmentSession, ControlCheckResult, EventRecord, Finding, USBDevice


@registry.register
class USBReconPlugin(BaseAssessmentPlugin):
    name = "usb_recon"
    version = "1.2.0"
    category = "hardware_recon"
    description = "Enumerate connected & historical USB and HID hardware devices from Windows registry and PnP Manager."

    def execute(self, session: AssessmentSession, allowlist: Optional[list[str]] = None, use_mock: bool = False, **kwargs: Any) -> list[USBDevice]:
        devices = usb_recon.enumerate_usb_devices(allowlist=allowlist, use_mock=use_mock)
        session.devices = devices
        desc = "USB/HID registry enumeration (HKLM\\SYSTEM\\...\\Enum) with live-status via CM_Locate_DevNodeW"
        if desc not in session.methods_used:
            session.methods_used.append(desc)
        return devices


@registry.register
class HIDAssessmentPlugin(BaseAssessmentPlugin):
    name = "hid_assessment"
    version = "1.2.0"
    category = "hid_assessment"
    description = "Heuristic risk assessment of HID devices to flag potential BadUSB / keystroke injection hardware."

    def is_applicable(self, session: AssessmentSession) -> bool:
        return True

    def execute(self, session: AssessmentSession, custom_hardware: Optional[dict[str, str]] = None, **kwargs: Any) -> list[Finding]:
        if not session.devices:
            # Auto-run usb_recon if devices list is empty
            session.devices = usb_recon.enumerate_usb_devices(use_mock=kwargs.get("use_mock", False))

        findings = hid_assessment.assess_hid_devices(session.devices, custom_programmable_hardware=custom_hardware)
        existing_ids = {f.finding_id for f in session.findings}
        new_findings = [f for f in findings if f.finding_id not in existing_ids]
        session.findings.extend(new_findings)

        desc = "HID heuristic risk assessment (indicator-based, no auto-verdicts)"
        if desc not in session.methods_used:
            session.methods_used.append(desc)
        return new_findings


@registry.register
class SecurityControlsPlugin(BaseAssessmentPlugin):
    name = "security_controls"
    version = "1.2.0"
    category = "control_validation"
    description = "Validate Windows security controls (BitLocker, USB restriction, autorun, audit policy)."

    def execute(self, session: AssessmentSession, baseline_overrides: Optional[dict[str, Any]] = None, **kwargs: Any) -> list[ControlCheckResult]:
        results = security_control_validation.run_all_checks(baseline=baseline_overrides)
        session.control_checks = results
        desc = f"Windows security control validation ({len(results)} checks: registry + PowerShell queries)"
        if desc not in session.methods_used:
            session.methods_used.append(desc)
        return results


@registry.register
class EventInvestigationPlugin(BaseAssessmentPlugin):
    name = "event_investigation"
    version = "1.2.0"
    category = "forensics"
    description = "Query Windows event logs for USB connection, installation, and driver lifecycle events."

    def execute(self, session: AssessmentSession, log_name: str = "System", max_records: int = 200, use_mock: bool = False, **kwargs: Any) -> list[EventRecord]:
        res = event_investigation.query_events(log_name=log_name, max_records=max_records, use_mock=use_mock)
        timeline = event_investigation.build_timeline(res.events)
        session.events = timeline
        desc = f"Windows Event Log query ({log_name})"
        if desc not in session.methods_used:
            session.methods_used.append(desc)
        if not res.accessible and res.error and res.error not in session.event_access_issues:
            session.event_access_issues.append(res.error)
        return timeline
