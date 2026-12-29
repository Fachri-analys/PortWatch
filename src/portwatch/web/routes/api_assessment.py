"""Assessment, Security Controls, Forensics & Reporting API routes."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..serializers import serialize_data
from ...service import PortWatchService

router = APIRouter(prefix="/api/assessment", tags=["Assessment & Compliance"])


def get_service(request: Request) -> PortWatchService:
    service = getattr(request.app.state, "service", None)
    if not service:
        raise HTTPException(status_code=500, detail="PortWatch service not initialized.")
    return service


class ScenarioCreateRequest(BaseModel):
    name: str = Field(..., description="Scenario name or title")
    description: str = Field(default="", description="Description of the test scenario")
    expected_detection: bool = Field(default=True, description="Whether defensive controls are expected to flag this")
    template_key: Optional[str] = Field(default=None, description="Optional key from scenario library")
    write_marker: bool = Field(default=False, description="Write benign proof-of-execution marker file")
    actual_detection: Optional[bool] = Field(default=None, description="Actual outcome observed in SIEM/EDR")
    evidence: Optional[str] = Field(default=None, description="Operator evidence notes")


class ScenarioVerifyRequest(BaseModel):
    actual_detection: bool = Field(..., description="True if SIEM/EDR detected the scenario")
    evidence: str = Field(..., min_length=1, description="Analyst verification evidence/notes")


class SecurityTestRunRequest(BaseModel):
    authorized: bool = Field(default=False, description="Explicit operator authorization to execute local validation tests")
    authorized_by: str = Field(default="", description="Operator name or authorization reference")
    test_ids: Optional[list[str]] = Field(default=None, description="Optional subset of test IDs to run")


class BaselineCompareRequest(BaseModel):
    baseline_path: str = Field(..., description="Path to saved baseline JSON file")


class SessionInitRequest(BaseModel):
    engagement_name: str = Field(default="Local Assessment")
    operator: str = Field(default="Analyst")


@router.get("/summary")
async def get_session_summary(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Retrieve full statistical overview of the active assessment session."""
    return serialize_data(service.get_session_summary())


@router.get("/findings")
async def get_findings(service: PortWatchService = Depends(get_service)) -> list[dict[str, Any]]:
    """Retrieve list of all findings identified in the session."""
    return serialize_data(service.session.findings)


@router.get("/controls")
async def get_controls(service: PortWatchService = Depends(get_service)) -> list[dict[str, Any]]:
    """Get security control check results."""
    return serialize_data(service.session.control_checks)


@router.post("/controls/validate")
async def validate_controls(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Execute Windows security control validation checks."""
    results = await asyncio.to_thread(service.run_control_validation)
    compliant = sum(1 for r in results if r.compliant is True)
    non_compliant = sum(1 for r in results if r.compliant is False)
    unknown = sum(1 for r in results if r.compliant is None)
    return {
        "status": "success",
        "total_checks": len(results),
        "compliant": compliant,
        "non_compliant": non_compliant,
        "unknown": unknown,
        "controls": serialize_data(results),
    }


@router.get("/scenarios")
async def get_scenarios(service: PortWatchService = Depends(get_service)) -> list[dict[str, Any]]:
    """Get list of recorded attack/detection scenarios."""
    return serialize_data(service.session.detection_scenarios)


@router.post("/scenarios")
async def record_scenario(
    payload: ScenarioCreateRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Record an authorized detection test scenario."""
    scenario = await asyncio.to_thread(
        service.record_attack_scenario,
        name=payload.name,
        description=payload.description,
        expected_detection=payload.expected_detection,
        template_key=payload.template_key,
        write_marker=payload.write_marker,
        actual_detection=payload.actual_detection,
        evidence=payload.evidence,
    )
    return {
        "status": "success",
        "scenario": serialize_data(scenario),
    }


@router.post("/scenarios/{index}/verify")
async def verify_scenario(
    index: int,
    payload: ScenarioVerifyRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Verify an existing pending detection scenario after SIEM/EDR review."""
    try:
        scenario = await asyncio.to_thread(
            service.verify_attack_scenario,
            index,
            payload.actual_detection,
            payload.evidence.strip(),
        )
    except IndexError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "status": "success",
        "scenario": serialize_data(scenario),
    }


@router.post("/scenarios/evaluate")
async def evaluate_detection_metrics(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Calculate detection metrics (Precision, Recall, Accuracy, F1) from verified scenarios."""
    metrics = service.run_detection_evaluation()
    return serialize_data(metrics)


@router.get("/tests")
async def get_security_tests(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Return real Security Testing & Validation catalog/results and coverage matrix."""
    return {
        "tests": serialize_data(service.get_security_tests()),
        "matrix": serialize_data(service.get_security_test_matrix()),
    }


@router.post("/tests/run")
async def run_security_tests(
    payload: SecurityTestRunRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Execute real, safe, authorized local security validation tests."""
    try:
        results = await asyncio.to_thread(
            service.run_security_tests,
            authorized=payload.authorized,
            authorized_by=payload.authorized_by,
            test_ids=payload.test_ids,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "status": "success",
        "tests": serialize_data(results),
        "matrix": serialize_data(service.get_security_test_matrix()),
    }


@router.post("/correlate")
async def correlate_findings(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Correlate findings against event logs to identify corroborating evidence."""
    correlations = await asyncio.to_thread(service.run_correlation)
    return {
        "status": "success",
        "correlations_count": len(correlations),
        "correlations": serialize_data(correlations),
    }


@router.post("/baseline/save")
async def save_baseline(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Snapshot current USB/HID devices and security controls to baseline.json."""
    saved_path = await asyncio.to_thread(service.save_baseline_snapshot)
    return {
        "status": "success",
        "baseline_path": str(saved_path),
        "message": "Baseline snapshot saved and registered in chain of custody.",
    }


@router.post("/baseline/compare")
async def compare_baseline(
    payload: BaselineCompareRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Compare active session with a previous baseline snapshot."""
    file_path = Path(payload.baseline_path)
    if not file_path.exists():
        raise HTTPException(status_code=400, detail=f"Baseline file not found at: {file_path}")

    drift = await asyncio.to_thread(service.compare_baseline_snapshot, file_path)
    return {
        "status": "success",
        "drift_count": len(drift),
        "drift_items": serialize_data(drift),
    }


@router.post("/reports/generate")
async def generate_reports(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Generate HTML Report, CSVs, JSON export, and SHA-256 integrity manifest."""
    artifacts = await asyncio.to_thread(service.generate_all_reports)
    return {
        "status": "success",
        "message": "All assessment artifacts generated successfully.",
        "artifacts": artifacts,
    }


@router.get("/integrity/verify")
async def verify_integrity(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Verify SHA-256 cryptographic hashes for forensic integrity."""
    results = service.verify_integrity()
    all_ok = all(r["ok"] for r in results) if results else True
    return {
        "status": "success",
        "all_valid": all_ok,
        "verified_count": len(results),
        "results": results,
    }


@router.post("/session/reset")
async def reset_session(
    payload: Optional[SessionInitRequest] = None,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Reset the current assessment session."""
    name = payload.engagement_name if payload else "Local Assessment"
    operator = payload.operator if payload else "Analyst"
    service.reset_session(engagement_name=name, operator=operator)
    return {"status": "success", "message": "Session reset complete."}


@router.post("/exfiltration")
async def run_exfiltration_scan(
    recent_minutes: int = 60,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Run USB data exfiltration and suspicious channel analysis."""
    findings = await asyncio.to_thread(
        service.run_exfiltration_analysis,
        recent_minutes=max(1, min(recent_minutes, 1440)),
    )
    return {
        "status": "success",
        "message": f"Analisis eksfiltrasi selesai: {len(findings)} temuan baru.",
        "findings_count": len(findings),
        "findings": serialize_data(findings),
    }


@router.get("/storyline")
async def get_incident_storyline(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Return Blast-Radius Score, Incident Storyline, and tailored Containment Playbook."""
    return serialize_data(service.get_incident_storyline_and_playbook())


@router.get("/allowlist-advisor")
async def get_allowlist_advisor(
    expiry_days: int = 90,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Generate a safe, expiry-aware rules.json allowlist draft from verified peripherals."""
    return serialize_data(service.get_smart_allowlist_draft(expiry_days=max(1, min(expiry_days, 365))))


@router.post("/deep-forensics")
async def run_deep_forensics(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Run post-unplug LNK/process forensics and non-USB physical vector checks."""
    findings = await asyncio.to_thread(service.run_deep_physical_and_post_unplug)
    return {
        "status": "success",
        "findings_count": len(findings),
        "findings": serialize_data(findings),
    }


@router.post("/tickets/open")
async def open_incident_ticket(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Open an incident ticket with Blast-Radius Score and containment playbook."""
    story = service.get_incident_storyline_and_playbook()
    ticket = service.ticket_connector.create_incident_ticket(
        hostname=service.session.system_info.get("Hostname", "local-host"),
        blast_score=story["blast_radius_score"],
        findings=service.session.findings,
        playbook=story["playbook"],
    )
    return {"status": "success", "ticket": serialize_data(ticket)}


@router.post("/tickets/{ticket_id}/close")
async def close_incident_ticket(
    ticket_id: str,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    ok = service.ticket_connector.close_incident_ticket(ticket_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Ticket not found.")
    return {"status": "success", "ticket_id": ticket_id, "ticket_status": "closed"}


@router.post("/canary/deploy")
async def deploy_canary(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Deploy a Canarytokens-inspired USB honeyfile tripwire."""
    rec = service.deploy_canary_tripwire()
    return {"status": "success", "canary": serialize_data(rec)}


@router.post("/canary/check")
async def check_canary(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Check deployed canary tripwires for tampering or removable-drive exfiltration."""
    findings = await asyncio.to_thread(service.check_canary_tripwires)
    return {"status": "success", "findings_count": len(findings), "findings": serialize_data(findings)}


@router.get("/hunt")
async def run_dfir_hunt(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Run Velociraptor-style USB artifact hunt and export USBGuard-style policy rules."""
    return serialize_data(await asyncio.to_thread(service.run_artifact_hunt_and_usbguard_export))


@router.post("/keystroke-dynamics")
async def check_keystroke_dynamics(intervals_ms: list[float]) -> dict[str, Any]:
    """Analyze Inter-Keystroke Latency (IKL) variance for paced BadUSB injection."""
    from ...research_defenses import analyze_keystroke_dynamics
    return analyze_keystroke_dynamics(intervals_ms)
