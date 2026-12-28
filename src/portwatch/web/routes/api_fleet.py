"""FastAPI REST API routes for PortWatch Central Fleet Controller."""
from __future__ import annotations

import asyncio
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..serializers import serialize_data
from .ws_events import manager as ws_manager
from ...auth import AuthenticatedPrincipal, UserRole, require_role
from ...fleet_controller import FleetController
from ...service import PortWatchService

router = APIRouter(prefix="/api/fleet", tags=["Fleet Management"])


def get_fleet_controller(request: Request) -> FleetController:
    service: PortWatchService = getattr(request.app.state, "service", None)
    if not service:
        raise HTTPException(status_code=500, detail="PortWatch service not initialized.")
    controller = getattr(service, "fleet_controller", None)
    if not controller:
        controller = FleetController(persist=True)
        service.fleet_controller = controller
    return controller


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class EnrollmentRequest(BaseModel):
    agent_id: str
    hostname: str
    os_info: str
    ip_address: str
    enrollment_token: str
    version: str = "1.0.0"


class HeartbeatRequest(BaseModel):
    agent_id: str
    status: str = "healthy"
    active_devices_count: int = 0
    quarantined_count: int = 0
    observed_vid_pids: Optional[list[str]] = None


class JITAccessCreateRequest(BaseModel):
    agent_id: str
    vid_pid: str
    device_name: str
    reason: str
    requested_by: str = "end-user"
    duration_minutes: int = 30


class FleetEventRequest(BaseModel):
    agent_id: str
    event_type: str
    timestamp: Optional[str] = None
    hostname: Optional[str] = None
    device: Optional[dict[str, Any]] = None
    fingerprint: Optional[dict[str, Any]] = None
    metrics: Optional[dict[str, Any]] = None
    quarantine_action: Optional[str] = None


class PolicyUpdateRequest(BaseModel):
    auto_quarantine: Optional[bool] = None
    global_allowlist: Optional[list[str]] = None
    allowed_microcontrollers: Optional[bool] = None


class DispatchScanRequest(BaseModel):
    target_ips: list[str] = Field(default_factory=list)
    all_online: bool = False
    scan_types: Optional[list[str]] = None
    export_reports: bool = True
    use_mock: bool = False


class CompleteJobRequest(BaseModel):
    agent_id: str
    status: str
    result_summary: dict[str, Any] = Field(default_factory=dict)
    saved_artifacts: list[str] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Fleet Endpoints
# ---------------------------------------------------------------------------

@router.post("/enroll")
async def enroll_agent(
    payload: EnrollmentRequest,
    request: Request,
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Enroll a new endpoint agent into the fleet."""
    ip_addr = payload.ip_address
    if (not ip_addr or ip_addr == "127.0.0.1") and request.client and request.client.host:
        if request.client.host not in ("127.0.0.1", "::1", "testclient"):
            ip_addr = request.client.host
    success, msg, policy = controller.enroll_endpoint(
        agent_id=payload.agent_id,
        hostname=payload.hostname,
        os_info=payload.os_info,
        ip_address=ip_addr,
        enrollment_token=payload.enrollment_token,
        version=payload.version,
    )
    if not success:
        raise HTTPException(status_code=403, detail=msg)
    await ws_manager.broadcast({"type": "fleet_enroll", "hostname": payload.hostname, "ip_address": ip_addr})
    return {
        "status": "success",
        "message": msg,
        "agent_id": payload.agent_id,
        "ip_address": ip_addr,
        "policy": policy,
    }


@router.post("/heartbeat")
async def process_heartbeat(
    payload: HeartbeatRequest,
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Receive heartbeat from endpoint agent and return latest active policy."""
    success, policy = controller.process_heartbeat(
        agent_id=payload.agent_id,
        status=payload.status,
        active_devices_count=payload.active_devices_count,
        quarantined_count=payload.quarantined_count,
    )
    if not success:
        raise HTTPException(status_code=404, detail="Agent not found or not enrolled.")
    if payload.observed_vid_pids is not None:
        controller.record_endpoint_inventory(payload.agent_id, payload.observed_vid_pids)
    pending_jobs = controller.pop_pending_jobs(payload.agent_id)
    return {
        "status": "success",
        "agent_id": payload.agent_id,
        "policy": policy,
        "pending_jobs": pending_jobs,
    }


@router.post("/events")
async def ingest_fleet_event(
    payload: FleetEventRequest,
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Ingest security alerts, hardware arrivals, and injection events from agents."""
    controller.record_security_event(
        agent_id=payload.agent_id,
        event_type=payload.event_type,
        data=payload.model_dump(exclude_none=True),
    )
    await ws_manager.broadcast({"type": "fleet_event", "event_type": payload.event_type, "agent_id": payload.agent_id})
    return {"status": "success", "message": "Event received and logged."}


@router.get("/endpoints")
async def list_fleet_endpoints(
    controller: FleetController = Depends(get_fleet_controller),
) -> list[dict[str, Any]]:
    """List all registered endpoints in the fleet."""
    return serialize_data(list(controller.endpoints.values()))


@router.get("/summary")
async def get_fleet_summary(
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Get high-level statistics across the fleet for the SOC Dashboard."""
    return controller.get_fleet_summary()


@router.post("/policy")
async def update_fleet_policy(
    payload: PolicyUpdateRequest,
    controller: FleetController = Depends(get_fleet_controller),
    _principal: AuthenticatedPrincipal = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    """Update global fleet security policies and propagated allowlists."""
    if payload.auto_quarantine is not None:
        controller.set_quarantine_mode(payload.auto_quarantine)
    if payload.global_allowlist is not None:
        controller.update_global_allowlist(payload.global_allowlist)
    if payload.allowed_microcontrollers is not None:
        controller.policy.allowed_microcontrollers = payload.allowed_microcontrollers

    return {"status": "success", "policy": controller.get_policy_dict()}


@router.post("/dispatch")
async def dispatch_fleet_scan(
    payload: DispatchScanRequest,
    controller: FleetController = Depends(get_fleet_controller),
    _principal: AuthenticatedPrincipal = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    """Queue assessment jobs for selected target IP(s) or all online endpoints."""
    if not payload.all_online and not payload.target_ips:
        raise HTTPException(status_code=400, detail="Pilih minimal satu target IP atau aktifkan all_online.")
    try:
        result = controller.dispatch_scan_by_ip(
            target_ips=payload.target_ips,
            all_online=payload.all_online,
            scan_types=payload.scan_types,
            export_reports=payload.export_reports,
            use_mock=payload.use_mock,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result["invalid_ips"]:
        raise HTTPException(
            status_code=400,
            detail=f"Format IP tidak valid: {', '.join(result['invalid_ips'])}",
        )
    if result["dispatched_count"] == 0 and result["not_found_ips"]:
        raise HTTPException(
            status_code=404,
            detail=f"Target IP belum terdaftar di fleet: {', '.join(result['not_found_ips'])}",
        )
    return serialize_data(result)


@router.post("/jobs/{job_id}/complete")
async def complete_fleet_job(
    job_id: str,
    payload: CompleteJobRequest,
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Record completion status, local artifact paths, and logs from target agent."""
    ok, msg = controller.complete_scan_job(
        job_id=job_id,
        agent_id=payload.agent_id,
        status=payload.status,
        result_summary=payload.result_summary,
        saved_artifacts=payload.saved_artifacts,
        logs=payload.logs,
        error=payload.error,
    )
    if not ok:
        status_code = 403 if "mismatch" in msg.lower() else 404
        raise HTTPException(status_code=status_code, detail=msg)
    await ws_manager.broadcast({"type": "fleet_job_complete", "job_id": job_id, "status": payload.status})
    return {"status": "success", "message": msg, "job_id": job_id}


@router.get("/jobs")
async def list_fleet_jobs(
    ip: Optional[str] = None,
    controller: FleetController = Depends(get_fleet_controller),
) -> list[dict[str, Any]]:
    """List dispatched fleet scan jobs, optionally filtered by target IP."""
    return serialize_data(controller.get_jobs(ip_address=ip))


@router.get("/logs")
async def list_fleet_logs(
    ip: Optional[str] = None,
    limit: int = 100,
    controller: FleetController = Depends(get_fleet_controller),
) -> list[dict[str, Any]]:
    """List clear fleet audit & execution logs, optionally filtered by target IP."""
    return serialize_data(controller.get_fleet_logs(limit=max(1, min(limit, 500)), ip_address=ip))


@router.post("/jit/request")
async def request_jit_usb_access(
    payload: JITAccessCreateRequest,
    controller: FleetController = Depends(get_fleet_controller),
) -> dict[str, Any]:
    """Submit a Just-in-Time temporary USB access request from an endpoint."""
    req = controller.request_jit_access(
        agent_id=payload.agent_id,
        vid_pid=payload.vid_pid,
        device_name=payload.device_name,
        reason=payload.reason,
        requested_by=payload.requested_by,
        duration_minutes=payload.duration_minutes,
    )
    return {"status": "success", "request": serialize_data(req)}


@router.post("/jit/{request_id}/approve")
async def approve_jit_usb_access(
    request_id: str,
    controller: FleetController = Depends(get_fleet_controller),
    principal: AuthenticatedPrincipal = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    ok, req = controller.approve_jit_access(request_id, reviewed_by=principal.principal_id)
    if not ok:
        raise HTTPException(status_code=404, detail="JIT request not found.")
    return {"status": "success", "request": serialize_data(req)}


@router.post("/jit/{request_id}/deny")
async def deny_jit_usb_access(
    request_id: str,
    controller: FleetController = Depends(get_fleet_controller),
    principal: AuthenticatedPrincipal = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    ok, req = controller.deny_jit_access(request_id, reviewed_by=principal.principal_id)
    if not ok:
        raise HTTPException(status_code=404, detail="JIT request not found.")
    return {"status": "success", "request": serialize_data(req)}


@router.get("/jit")
async def list_jit_requests(
    controller: FleetController = Depends(get_fleet_controller),
) -> list[dict[str, Any]]:
    return serialize_data(controller.get_jit_requests())


@router.get("/anomalies")
async def get_peer_group_anomalies(
    controller: FleetController = Depends(get_fleet_controller),
) -> list[dict[str, Any]]:
    """Detect rare VID:PID hardware outliers across enrolled fleet peers."""
    return serialize_data(controller.detect_peer_group_anomalies())
