"""Jinja2 View routes for PortWatch Local Web Dashboard."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from ...auth import SecurityManager, default_security_manager
from ...fleet_controller import FleetController
from ...paths import get_bundle_dir
from ...service import PortWatchService

router = APIRouter(tags=["Frontend Views"])

TEMPLATE_DIR = get_bundle_dir() / "portwatch" / "web" / "templates"
if not TEMPLATE_DIR.exists():
    TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def get_service(request: Request) -> PortWatchService:
    service = getattr(request.app.state, "service", None)
    if not service:
        raise HTTPException(status_code=500, detail="PortWatch service not initialized.")
    return service


@router.get("/", response_class=HTMLResponse)
async def view_dashboard(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    summary = service.get_session_summary()
    readiness = service.get_readiness_info()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "page_title": "Executive Dashboard",
            "active_page": "dashboard",
            "summary": summary,
            "readiness": readiness,
            "session": service.session,
        },
    )


@router.get("/devices", response_class=HTMLResponse)
async def view_devices(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="devices.html",
        context={
            "page_title": "USB & HID Inventory",
            "active_page": "devices",
            "devices": service.session.devices,
        },
    )


@router.get("/controls", response_class=HTMLResponse)
async def view_controls(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="controls.html",
        context={
            "page_title": "Security Control Validation",
            "active_page": "controls",
            "controls": service.session.control_checks,
        },
    )


@router.get("/findings", response_class=HTMLResponse)
async def view_findings(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="findings.html",
        context={
            "page_title": "Findings & MITRE ATT&CK",
            "active_page": "findings",
            "findings": service.session.findings,
            "storyline_pack": service.get_incident_storyline_and_playbook(),
        },
    )


@router.get("/events", response_class=HTMLResponse)
async def view_events(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="events.html",
        context={
            "page_title": "Forensic Event Timeline",
            "active_page": "events",
            "events": service.session.events,
            "access_issues": service.session.event_access_issues,
        },
    )


@router.get("/scenarios", response_class=HTMLResponse)
async def view_scenarios(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    metrics = service.run_detection_evaluation()
    security_tests = service.get_security_tests()
    test_matrix = service.get_security_test_matrix()
    return templates.TemplateResponse(
        request=request,
        name="scenarios.html",
        context={
            "page_title": "Security Testing & Matrix",
            "active_page": "scenarios",
            "security_tests": security_tests,
            "test_matrix": test_matrix,
            "scenarios": service.session.detection_scenarios,
            "metrics": metrics,
        },
    )


@router.get("/reports", response_class=HTMLResponse)
async def view_reports(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="reports.html",
        context={
            "page_title": "Reports & Chain of Custody",
            "active_page": "reports",
            "session": service.session,
            "output_dir": str(service.output_dir),
            "artifacts": service.session.custody_log,
        },
    )


@router.get("/fleet", response_class=HTMLResponse)
async def view_fleet(request: Request, service: PortWatchService = Depends(get_service)) -> HTMLResponse:
    controller = getattr(service, "fleet_controller", None)
    if not controller:
        controller = FleetController(persist=True)
        service.fleet_controller = controller
    return templates.TemplateResponse(
        request=request,
        name="fleet.html",
        context={
            "page_title": "Fleet & LAN Target Dispatch",
            "active_page": "fleet",
            "summary": controller.get_fleet_summary(),
            "endpoints": list(controller.endpoints.values()),
            "jobs": controller.get_jobs(),
            "fleet_logs": controller.get_fleet_logs(limit=100),
            "jit_requests": controller.get_jit_requests(),
            "peer_anomalies": controller.detect_peer_group_anomalies(),
            "controller_host": request.url.hostname or "127.0.0.1",
            "controller_port": request.url.port or 8000,
        },
    )


class BrowserLoginRequest(BaseModel):
    api_key: str


@router.get("/api/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    sec: SecurityManager = getattr(request.app.state, "security_manager", default_security_manager)
    principal = None
    if sec.auth_enabled:
        cookie_tok = request.cookies.get("portwatch_token")
        if cookie_tok:
            principal = sec.verify_bearer_token(cookie_tok)
    return {
        "auth_enabled": sec.auth_enabled,
        "authenticated": (not sec.auth_enabled) or (principal is not None),
        "principal": principal.principal_id if principal else ("local_operator" if not sec.auth_enabled else None),
    }


@router.post("/api/auth/login")
async def auth_login(payload: BrowserLoginRequest, request: Request, response: Response) -> dict[str, Any]:
    sec: SecurityManager = getattr(request.app.state, "security_manager", default_security_manager)
    principal = sec.verify_api_key(payload.api_key.strip())
    if not principal:
        raise HTTPException(status_code=401, detail="API Key tidak valid.")
    token = sec.create_bearer_token(principal.principal_id, principal.role, ttl_seconds=28800)
    response.set_cookie(
        key="portwatch_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=28800,
    )
    return {"status": "success", "principal": principal.principal_id, "role": principal.role.value}


@router.post("/api/auth/logout")
async def auth_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie("portwatch_token")
    return {"status": "success"}


@router.get("/api/runtime-status")
async def runtime_status(request: Request, service: PortWatchService = Depends(get_service)) -> dict[str, Any]:
    """Return honest live status of PnP watcher, ActiveDefense shield, and WebSocket clients."""
    from .ws_events import manager as ws_manager
    watcher_running = bool(service.watcher and service.watcher.is_running())
    shield_armed = not bool(service.defense_manager.dry_run)
    return {
        "watcher_running": watcher_running,
        "shield_armed": shield_armed,
        "ws_clients": len(ws_manager.active_connections),
    }
