"""Application Firewall, Network Perimeter Defense & Rate Limiter for PortWatch.

Features:
1. IP Allowlist & Denylist (Supports IPv4/IPv6 single addresses and CIDR subnets)
2. Automated Brute-Force Defense (Fail2Ban: auto-blocks IPs after repeated auth failures)
3. Sliding-Window Rate Limiter (Token Bucket with standard HTTP 429 & Retry-After headers)
4. Comprehensive ASGI / Starlette Middleware
"""
from __future__ import annotations

import ipaddress
import logging
import time
from collections import defaultdict
from typing import Optional

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from .error_handling import (
    IPBlockedException,
    RateLimitExceededException,
    make_problem_response,
)

log = logging.getLogger("portwatch.firewall")


class IPFirewall:
    """Evaluates incoming client IP addresses against CIDR allowlists, denylists, and dynamic bans."""

    DEFAULT_ALLOWED_NETWORKS = [
        "127.0.0.1/32",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]

    def __init__(
        self,
        allowed_cidrs: Optional[list[str]] = None,
        denied_ips: Optional[list[str]] = None,
        enable_allowlist: bool = False,
        max_auth_failures: int = 5,
        ban_duration_seconds: int = 300,
    ):
        self.enable_allowlist = enable_allowlist
        self.max_auth_failures = max_auth_failures
        self.ban_duration_seconds = ban_duration_seconds

        # Parse allowed networks
        cidrs = allowed_cidrs if allowed_cidrs is not None else self.DEFAULT_ALLOWED_NETWORKS
        self._allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for c in cidrs:
            try:
                self._allowed_networks.append(ipaddress.ip_network(c.strip(), strict=False))
            except ValueError as exc:
                log.warning("Invalid CIDR network ignored: %s (%s)", c, exc)

        # Denied static list
        self._denied_ips: set[str] = set(denied_ips or [])

        # Dynamic ban state: ip -> ban_expiry_timestamp
        self._banned_ips: dict[str, float] = {}

        # Auth failure tracking: ip -> list of failure timestamps
        self._auth_failures: dict[str, list[float]] = defaultdict(list)

    def extract_client_ip(self, request: Request) -> str:
        """Safely extracts the originating client IP from the request."""
        # Prefer X-Forwarded-For if reverse proxy headers are present
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            client_ip = forwarded_for.split(",")[0].strip()
            return client_ip

        if request.client and request.client.host:
            return request.client.host

        return "127.0.0.1"

    def record_auth_failure(self, client_ip: str) -> None:
        """Records an authentication failure from an IP and triggers Fail2Ban if threshold exceeded."""
        now = time.time()
        failures = self._auth_failures[client_ip]
        # Keep failures within the last 60 seconds
        cutoff = now - 60.0
        failures = [t for t in failures if t > cutoff]
        failures.append(now)
        self._auth_failures[client_ip] = failures

        if len(failures) >= self.max_auth_failures:
            ban_expiry = now + self.ban_duration_seconds
            self._banned_ips[client_ip] = ban_expiry
            log.warning(
                "SECURITY_EVENT: IP %s auto-banned for %ds due to %d repeated auth failures.",
                client_ip,
                self.ban_duration_seconds,
                len(failures),
            )

    def is_ip_allowed(self, client_ip: str) -> tuple[bool, str]:
        """Checks if a client IP is permitted to communicate with PortWatch."""
        now = time.time()

        # 1. Check dynamic bans
        if client_ip in self._banned_ips:
            expiry = self._banned_ips[client_ip]
            if now < expiry:
                remaining = int(expiry - now)
                return False, f"IP is temporarily banned due to repeated violations ({remaining}s remaining)."
            else:
                del self._banned_ips[client_ip]
                self._auth_failures.pop(client_ip, None)

        # 2. Check static deny list
        if client_ip in self._denied_ips:
            return False, "IP is explicitly blacklisted by security policy."

        # 3. Check allowlist if enabled
        if self.enable_allowlist:
            try:
                addr = ipaddress.ip_address(client_ip)
                matches_allowed = any(addr in net for net in self._allowed_networks)
                if not matches_allowed:
                    return False, f"IP {client_ip} is not in the allowed corporate CIDR ranges."
            except ValueError:
                return False, f"Invalid client IP format: {client_ip}."

        return True, "Permitted"


class RateLimiter:
    """Sliding-window request rate limiter per client IP."""

    def __init__(self, requests_per_minute: int = 120, burst_allowance: int = 20):
        self.requests_per_minute = requests_per_minute
        self.burst_allowance = burst_allowance
        self.max_tokens = requests_per_minute + burst_allowance
        # IP -> list of request timestamps
        self._requests: dict[str, list[float]] = defaultdict(list)

    def check_rate_limit(self, client_ip: str) -> tuple[bool, int, int]:
        """Checks if request is within limits. Returns (is_allowed, remaining_quota, retry_after)."""
        now = time.time()
        window_start = now - 60.0

        # Purge timestamps outside the 60s sliding window
        recent = [t for t in self._requests[client_ip] if t > window_start]
        count = len(recent)

        if count >= self.max_tokens:
            oldest = recent[0]
            retry_after = max(1, int(oldest + 60.0 - now))
            self._requests[client_ip] = recent
            return False, 0, retry_after

        recent.append(now)
        self._requests[client_ip] = recent
        remaining = max(0, self.max_tokens - len(recent))
        return True, remaining, 0


class PortWatchFirewallMiddleware(BaseHTTPMiddleware):
    """Starlette/FastAPI middleware executing IP firewalling and rate limiting."""

    def __init__(
        self,
        app,
        firewall: Optional[IPFirewall] = None,
        rate_limiter: Optional[RateLimiter] = None,
    ):
        super().__init__(app)
        self.firewall = firewall or IPFirewall()
        self.rate_limiter = rate_limiter or RateLimiter()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        client_ip = self.firewall.extract_client_ip(request)

        # 1. IP Firewall Verification
        allowed, reason = self.firewall.is_ip_allowed(client_ip)
        if not allowed:
            log.warning("SECURITY_EVENT: IP_FIREWALL_BLOCKED - %s blocked: %s", client_ip, reason)
            return make_problem_response(
                request=request,
                status_code=403,
                error_code="IP_FIREWALL_BLOCKED",
                title="IP Access Denied by Firewall",
                detail=f"Access denied by firewall policy: {reason}",
            )

        # 2. Rate Limiting Check (Skip static assets for performance)
        path = request.url.path
        if not path.startswith("/static"):
            ok, remaining, retry_after = self.rate_limiter.check_rate_limit(client_ip)
            if not ok:
                log.warning("SECURITY_EVENT: RATE_LIMIT_EXCEEDED - %s on %s", client_ip, path)
                return make_problem_response(
                    request=request,
                    status_code=429,
                    error_code="RATE_LIMIT_EXCEEDED",
                    title="Too Many Requests",
                    detail=f"Rate limit exceeded ({self.rate_limiter.max_tokens} req/min). Try again in {retry_after}s.",
                    headers={"Retry-After": str(retry_after)},
                )

        response = await call_next(request)

        # Attach RateLimit headers
        response.headers["X-RateLimit-Limit"] = str(self.rate_limiter.max_tokens)
        response.headers["X-Security-Firewall"] = "PortWatch-Active-Shield"

        return response
