"""PortWatch Centralized Error Handling, Domain Exceptions & RFC 7807 Problem Details.

Provides a unified, structured error hierarchy and FastAPI exception handlers to
ensure all operational and security errors are strictly handled, safely logged,
and formatted without internal information disclosure.
"""
from __future__ import annotations

import logging
import traceback
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

log = logging.getLogger("portwatch.errors")


# ============================================================================
# RFC 7807 Problem Detail Schema
# ============================================================================

class ProblemDetail(BaseModel):
    """RFC 7807 Problem Details for HTTP APIs."""

    type: str = Field(..., description="URI reference identifying the problem category")
    title: str = Field(..., description="Short, human-readable summary of problem")
    status: int = Field(..., description="HTTP status code")
    detail: str = Field(..., description="Human-readable explanation specific to this occurrence")
    instance: str = Field(..., description="URI reference identifying the specific occurrence (request path)")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp")
    error_code: str = Field(..., description="Application-level structured machine-readable error code")
    invalid_params: Optional[list[dict[str, Any]]] = Field(
        default=None, description="Validation failure details per parameter"
    )


# ============================================================================
# Custom Domain Exception Hierarchy
# ============================================================================

class PortWatchException(Exception):
    """Base exception for all PortWatch domain errors."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "INTERNAL_PORTWATCH_ERROR"
    title: str = "Internal System Error"

    def __init__(self, message: str, detail: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.detail = detail or message


class SecurityException(PortWatchException):
    """Base exception for security, policy, and perimeter violations."""

    status_code: int = status.HTTP_403_FORBIDDEN
    error_code: str = "SECURITY_VIOLATION"
    title: str = "Security Violation"


class AuthenticationFailedException(SecurityException):
    """Raised when authentication credentials (API key, bearer token) are missing or invalid."""

    status_code: int = status.HTTP_401_UNAUTHORIZED
    error_code: str = "AUTHENTICATION_REQUIRED"
    title: str = "Authentication Failed"


class PermissionDeniedException(SecurityException):
    """Raised when an authenticated principal lacks the required role or privilege."""

    status_code: int = status.HTTP_403_FORBIDDEN
    error_code: str = "INSUFFICIENT_PERMISSIONS"
    title: str = "Permission Denied"


class IPBlockedException(SecurityException):
    """Raised when an incoming IP address is denied by the internal firewall policy."""

    status_code: int = status.HTTP_403_FORBIDDEN
    error_code: str = "IP_FIREWALL_BLOCKED"
    title: str = "IP Access Denied by Firewall"


class RateLimitExceededException(SecurityException):
    """Raised when an endpoint or IP exceeds the allowable request velocity."""

    status_code: int = status.HTTP_429_TOO_MANY_REQUESTS
    error_code: str = "RATE_LIMIT_EXCEEDED"
    title: str = "Too Many Requests"

    def __init__(self, message: str, retry_after: int = 60):
        super().__init__(message)
        self.retry_after = retry_after


HTTP_422_STATUS = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)


class InputValidationException(PortWatchException):
    """Raised when user-supplied or hardware-supplied inputs violate safety boundaries."""

    status_code: int = HTTP_422_STATUS
    error_code: str = "VALIDATION_FAILED"
    title: str = "Input Validation Failed"

    def __init__(self, message: str, invalid_params: Optional[list[dict[str, Any]]] = None):
        super().__init__(message)
        self.invalid_params = invalid_params or []


class ResourceNotFoundException(PortWatchException):
    """Raised when a requested device, finding, or session does not exist."""

    status_code: int = status.HTTP_404_NOT_FOUND
    error_code: str = "RESOURCE_NOT_FOUND"
    title: str = "Resource Not Found"


class DeviceQuarantineException(PortWatchException):
    """Raised when an active defense quarantine action fails."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "QUARANTINE_FAILED"
    title: str = "Quarantine Action Failed"


# ============================================================================
# Global FastAPI Exception Handlers
# ============================================================================

def make_problem_response(
    request: Request,
    status_code: int,
    error_code: str,
    title: str,
    detail: str,
    invalid_params: Optional[list[dict[str, Any]]] = None,
    headers: Optional[dict[str, str]] = None,
) -> JSONResponse:
    """Format and return a standardized RFC 7807 JSON response."""
    now_utc = datetime.now(timezone.utc).isoformat()
    problem = ProblemDetail(
        type=f"https://portwatch.internal/errors/{error_code.lower()}",
        title=title,
        status=status_code,
        detail=detail,
        instance=request.url.path,
        timestamp=now_utc,
        error_code=error_code,
        invalid_params=invalid_params,
    )
    resp_headers = headers or {}
    resp_headers["Content-Type"] = "application/problem+json"
    return JSONResponse(status_code=status_code, content=problem.model_dump(), headers=resp_headers)


def register_error_handlers(app: FastAPI) -> None:
    """Registers unified RFC 7807 exception handlers on the FastAPI app."""

    @app.exception_handler(PortWatchException)
    async def portwatch_exception_handler(request: Request, exc: PortWatchException) -> Response:
        log.warning(
            "PortWatchException handled: [%s] %s on %s",
            exc.error_code,
            exc.message,
            request.url.path,
        )
        headers = {}
        if isinstance(exc, RateLimitExceededException):
            headers["Retry-After"] = str(exc.retry_after)
        elif isinstance(exc, AuthenticationFailedException):
            headers["WWW-Authenticate"] = "Bearer, ApiKey"

        invalid_params = getattr(exc, "invalid_params", None)
        return make_problem_response(
            request=request,
            status_code=exc.status_code,
            error_code=exc.error_code,
            title=exc.title,
            detail=exc.message,
            invalid_params=invalid_params,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> Response:
        errors = []
        for err in exc.errors():
            loc = " -> ".join(str(l) for l in err.get("loc", []))
            errors.append({
                "field": loc,
                "message": err.get("msg", "Invalid parameter"),
                "type": err.get("type", "value_error"),
            })
        log.info("RequestValidationError on %s: %s", request.url.path, errors)
        return make_problem_response(
            request=request,
            status_code=HTTP_422_STATUS,
            error_code="REQUEST_VALIDATION_ERROR",
            title="Request Validation Failed",
            detail=f"{len(errors)} field(s) failed validation.",
            invalid_params=errors,
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> Response:
        return make_problem_response(
            request=request,
            status_code=exc.status_code,
            error_code=f"HTTP_{exc.status_code}",
            title="HTTP Error",
            detail=str(exc.detail),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
        log.error("Unhandled internal exception on %s: %s\n%s", request.url.path, exc, traceback.format_exc())
        return make_problem_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="INTERNAL_SERVER_ERROR",
            title="Internal Server Error",
            detail="An unexpected internal error occurred. Detailed error has been safely logged.",
        )
