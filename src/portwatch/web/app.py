"""FastAPI application factory for PortWatch Local Web Dashboard & Security Gateway."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .routes.api_assessment import router as assessment_router
from .routes.api_fleet import router as fleet_router
from .routes.api_recon import router as recon_router
from .routes.views import router as views_router
from .routes.ws_events import manager as ws_manager, router as ws_router
from .. import __version__ as app_version
from ..auth import SecurityManager, default_security_manager
from ..error_handling import register_error_handlers
from ..firewall import IPFirewall, PortWatchFirewallMiddleware, RateLimiter
from ..paths import get_bundle_dir
from ..service import PortWatchService

STATIC_DIR = get_bundle_dir() / "portwatch" / "web" / "static"
if not STATIC_DIR.exists():
    STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    service: Optional[PortWatchService] = None,
    security_manager: Optional[SecurityManager] = None,
    firewall: Optional[IPFirewall] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> FastAPI:
    """Create and configure a production-grade, hardened FastAPI application."""
    app = FastAPI(
        title="PortWatch — Local Security Assessment Dashboard",
        description="Local Web Interface and REST API for PortWatch USB Recon & Forensic Audit Toolkit.",
        version=app_version,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # Initialize shared components on app.state
    app.state.service = service or PortWatchService()
    app.state.security_manager = security_manager or default_security_manager
    app.state.firewall = firewall or IPFirewall()
    app.state.rate_limiter = rate_limiter or RateLimiter()

    # Mount static assets if present
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        ico_file = STATIC_DIR / "favicon.ico"
        if ico_file.exists():
            return FileResponse(ico_file)
        return Response(status_code=404)

    # 1. Register RFC 7807 Error Handlers
    register_error_handlers(app)

    # 2. Security Headers Middleware
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self' ws: wss:;"
        )
        return response

    # 3. Network Perimeter Firewall & Rate Limiting Middleware
    app.add_middleware(
        PortWatchFirewallMiddleware,
        firewall=app.state.firewall,
        rate_limiter=app.state.rate_limiter,
    )

    # 4. Restrict CORS to localhost and internal loopback for cybersecurity defense
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost",
            "http://127.0.0.1",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        ],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # 5. Include API routes
    app.include_router(views_router)
    app.include_router(recon_router)
    app.include_router(assessment_router)
    app.include_router(fleet_router)
    app.include_router(ws_router)

    return app
