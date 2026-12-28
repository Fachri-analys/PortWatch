"""Reconnaissance and Hardware Assessment API routes."""
from __future__ import annotations

import asyncio
from dataclasses import asdict
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..serializers import serialize_data
from ...models import USBDevice
from ...service import PortWatchService

router = APIRouter(prefix="/api/recon", tags=["Reconnaissance"])


def get_service(request: Request) -> PortWatchService:
    service = getattr(request.app.state, "service", None)
    if not service:
        raise HTTPException(status_code=500, detail="PortWatch service not initialized.")
    return service


class USBScanRequest(BaseModel):
    allowlist: Optional[list[str]] = Field(default=None, description="List of authorized VID:PID or Device IDs")
    use_mock: Optional[bool] = Field(default=None, description="Force mock data regardless of OS")


class EventQueryRequest(BaseModel):
    log_name: str = Field(default="System", description="Windows Event log name (System, Security, etc.)")
    max_records: int = Field(default=200, ge=1, le=2000, description="Max event entries to read")
    usb_only: bool = Field(default=False, description="Filter to USB/PnP/Driver forensic Event IDs only")
    use_mock: Optional[bool] = Field(default=None, description="Force mock data")


@router.get("/readiness")
async def get_system_readiness(service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Retrieve system platform, permissions, and tool readiness status."""
    return serialize_data(service.get_readiness_info())


@router.get("/devices")
async def get_discovered_devices(service: PortWatchService = Depends(get_service)) -> list[dict[str, Any]]:
    """Get list of all USB and HID devices enumerated in the current session."""
    return serialize_data(service.session.devices)


@router.post("/usb/scan")
async def trigger_usb_scan(
    payload: Optional[USBScanRequest] = None,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Execute USB and HID device enumeration asynchronously."""
    allowlist = payload.allowlist if payload else None
    use_mock = payload.use_mock if payload else None

    # Offload blocking registry/hardware I/O to background thread
    devices = await asyncio.to_thread(service.run_usb_recon, allowlist=allowlist, use_mock=use_mock)

    unknown_status = sum(1 for d in devices if d.status.startswith("Unknown"))
    return {
        "status": "success",
        "message": f"Successfully enumerated {len(devices)} device(s).",
        "device_count": len(devices),
        "unknown_status_count": unknown_status,
        "devices": serialize_data(devices),
    }


@router.post("/hid/assess")
async def trigger_hid_assessment(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Execute heuristic assessment on discovered HID devices to detect BadUSB / keystroke injection risks."""
    findings = await asyncio.to_thread(service.run_hid_assessment)
    return {
        "status": "success",
        "message": f"HID assessment generated {len(findings)} finding(s).",
        "finding_count": len(findings),
        "findings": serialize_data(findings),
    }


@router.get("/events")
async def get_events_timeline(service: PortWatchService = Depends(get_service)) -> list[dict[str, Any]]:
    """Get list of Windows event records collected during session."""
    return serialize_data(service.session.events)


@router.post("/events/query")
async def trigger_event_query(
    payload: EventQueryRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Query Windows Event Log for hardware connection and driver activity."""
    events = await asyncio.to_thread(
        service.run_event_investigation,
        log_name=payload.log_name,
        max_records=payload.max_records,
        usb_only=payload.usb_only,
        use_mock=payload.use_mock,
    )
    return {
        "status": "success",
        "log_name": payload.log_name,
        "records_retrieved": len(events),
        "access_issues": service.session.event_access_issues,
        "events": serialize_data(events),
    }


# ---------------------------------------------------------------------------
# Phase 2: Advanced Hardware & USB/HID Capabilities
# ---------------------------------------------------------------------------


class DuckyScriptRequest(BaseModel):
    script_text: str = Field(..., min_length=1, description="DuckyScript payload text to analyze")


@router.post("/fingerprint")
async def trigger_device_fingerprint(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Run heuristic VID/PID fingerprinting on session devices to detect spoofing."""
    results = await asyncio.to_thread(service.fingerprint_devices)
    spoofed = [r for r in results if r.is_spoofed]
    return {
        "status": "success",
        "total_devices": len(results),
        "spoofed_count": len(spoofed),
        "results": serialize_data([asdict(r) for r in results]),
    }


@router.post("/fuzz")
async def trigger_driver_robustness(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Run safe USB descriptor fuzzing suite to evaluate local driver parsing resilience."""
    scorecard = await asyncio.to_thread(service.evaluate_driver_robustness)
    return {
        "status": "success",
        "total_vectors": scorecard.total_vectors,
        "handled_safely": scorecard.handled_safely,
        "unhandled_failures": scorecard.unhandled_failures,
        "resilience_percentage": scorecard.resilience_percentage,
        "rating": scorecard.rating,
        "results": serialize_data([asdict(r) for r in scorecard.results]),
    }


@router.post("/ducky/analyze")
async def analyze_ducky_script(
    payload: DuckyScriptRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Parse and analyze a DuckyScript payload for timing metrics and risk indicators."""
    result = service.analyze_ducky_script(payload.script_text)
    return {
        "status": "success",
        "analysis": serialize_data(asdict(result)),
    }


@router.get("/hardware-profiles")
async def get_hardware_profiles(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Retrieve target microcontroller profiles (ESP32-S3, LilyGO T-Dongle-S3, Teensy)."""
    return {
        "status": "success",
        "profiles": service.get_hardware_profiles(),
    }


@router.get("/benign-script")
async def get_benign_marker_script(
    marker_path: str = r"%TEMP%\portwatch_proof.txt",
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Generate a benign proof-of-concept DuckyScript for endpoint control audit."""
    return {
        "status": "success",
        "script": service.generate_benign_marker_script(marker_path=marker_path),
    }



# ---------------------------------------------------------------------------
# Advanced Precision, Active Defense & Forensics Routes
# ---------------------------------------------------------------------------


class QuarantineRequest(BaseModel):
    device_id: str = Field(..., description="Full Windows device instance ID")
    spoof_score: float = Field(default=0.85, ge=0.0, le=1.0)
    reason: str = Field(default="Manual security quarantine via dashboard")


class KeystrokeSimulationRequest(BaseModel):
    char_count: int = Field(default=40, ge=5, le=500)
    fixed_delay_ms: float = Field(default=10.0, ge=1.0, le=500.0)


@router.get("/topology")
async def get_usb_topology(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Retrieve visual USB topology hierarchy for dashboard tree rendering."""
    tree = await asyncio.to_thread(service.get_usb_topology_tree)
    return {"status": "success", "topology": serialize_data(tree)}


@router.post("/quarantine")
async def trigger_quarantine(
    payload: QuarantineRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Execute automated devnode quarantine or dry-run evaluation."""
    target_dev = next((d for d in service.session.devices if d.device_id == payload.device_id), None)
    if not target_dev:
        target_dev = USBDevice(
            device_id=payload.device_id,
            vendor_id=None,
            product_id=None,
            friendly_name=payload.device_id,
            manufacturer=None,
            serial_number=payload.device_id,
        )
    record = await asyncio.to_thread(
        service.enforce_device_quarantine,
        device=target_dev,
        spoof_score=payload.spoof_score,
        reason=payload.reason,
    )
    return {"status": "success", "quarantine_record": serialize_data(asdict(record))}


@router.post("/restore")
async def trigger_restore(
    device_id: str,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Restore a previously disabled devnode."""
    ok, err = await asyncio.to_thread(service.restore_quarantined_device, device_id=device_id)
    return {"status": "success" if ok else "failed", "device_id": device_id, "error": err}


@router.get("/forensics/setupapi")
async def get_setupapi_forensics(
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Extract historical first-time installation forensics from setupapi.dev.log."""
    records = await asyncio.to_thread(service.parse_setupapi_forensics)
    return {
        "status": "success",
        "total_records": len(records),
        "records": serialize_data([asdict(r) for r in records]),
    }


@router.post("/keystroke/simulate")
async def simulate_keystroke_injection(
    payload: KeystrokeSimulationRequest,
    service: PortWatchService = Depends(get_service),
) -> dict[str, Any]:
    """Simulate a high-speed BadUSB keystroke injection stream and evaluate Shield detection."""
    results = service.keystroke_shield.simulate_attack_stream(
        char_count=payload.char_count, fixed_delay_ms=payload.fixed_delay_ms
    )
    last_metric = results[-1] if results else None
    return {
        "status": "success",
        "attack_detected": last_metric.is_injection_attack if last_metric else False,
        "kpm": last_metric.current_kpm if last_metric else 0.0,
        "jitter_variance_ms": last_metric.timing_variance_ms if last_metric else 0.0,
        "metrics": serialize_data(asdict(last_metric)) if last_metric else None,
    }
