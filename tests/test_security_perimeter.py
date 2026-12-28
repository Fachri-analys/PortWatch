"""Comprehensive Unit and Integration Tests for PortWatch Security Perimeter.

Validates:
1. Input Sanitization & Anti-Injection Protection (Device ID & Path Traversal)
2. Authentication, Signed Tokens & Role-Based Access Control (RBAC)
3. Application Network Firewall (CIDR Allowlist, Denylist, Fail2Ban)
4. Sliding-Window Rate Limiting (Token Bucket & HTTP 429 Retry-After)
5. RFC 7807 Problem Details & Central Exception Handling
"""
from __future__ import annotations

import time
import pytest
from fastapi.testclient import TestClient

from portwatch.auth import (
    AuthenticatedPrincipal,
    SecurityManager,
    UserRole,
)
from portwatch.error_handling import (
    AuthenticationFailedException,
    IPBlockedException,
    InputValidationException,
    PermissionDeniedException,
    RateLimitExceededException,
)
from portwatch.firewall import IPFirewall, RateLimiter
from portwatch.service import PortWatchService
from portwatch.validation import (
    sanitize_device_id,
    sanitize_path_segment,
    validate_hex_id,
    validate_ip_address_or_network,
    validate_safe_string,
)
from portwatch.web.app import create_app


# ============================================================================
# 1. Validation & Anti-Injection Tests
# ============================================================================

def test_sanitize_device_id_valid_patterns():
    valid_ids = [
        r"USB\VID_046D&PID_C52B\6&23B9C18&0&1",
        r"HID\VID_16C0&PID_0486\REV_0100",
        r"USB\VID_303A&PID_1001\00000000",
    ]
    for vid in valid_ids:
        cleaned = sanitize_device_id(vid)
        assert cleaned == vid


def test_sanitize_device_id_rejects_command_injection():
    injections = [
        r"USB\VID_046D; rm -rf /",
        r"USB\VID_046D | calc.exe",
        r"USB\VID_046D & notepad.exe",
        r"USB\VID_046D `whoami`",
        r"USB\VID_046D > C:\pwned.txt",
        "USB\\VID_046D\nformat C:",
    ]
    for inj in injections:
        with pytest.raises(InputValidationException) as exc_info:
            sanitize_device_id(inj)
        assert "illegal" in str(exc_info.value).lower() or "invalid" in str(exc_info.value).lower()


def test_sanitize_device_id_rejects_path_traversal():
    traversals = [
        r"..\..\..\Windows\System32\cmd.exe",
        r"\\\\192.168.1.100\share\evil",
    ]
    for tr in traversals:
        with pytest.raises(InputValidationException):
            sanitize_device_id(tr)


def test_sanitize_path_segment_prevents_traversal():
    assert sanitize_path_segment("../../../etc/shadow") == "etc_shadow"
    assert sanitize_path_segment(r"..\..\boot.ini") == "boot.ini"
    assert sanitize_path_segment("legit_report_2026") == "legit_report_2026"
    assert sanitize_path_segment("") == "report"


def test_validate_hex_id():
    assert validate_hex_id("046d") == "046D"
    assert validate_hex_id("C52B") == "C52B"
    assert validate_hex_id(None) is None

    invalid = ["046", "046DD", "GGGG", "04-D"]
    for inv in invalid:
        with pytest.raises(InputValidationException):
            validate_hex_id(inv)


def test_validate_ip_address_or_network():
    assert validate_ip_address_or_network("192.168.1.1") is True
    assert validate_ip_address_or_network("10.0.0.0/8") is True
    assert validate_ip_address_or_network("::1") is True
    assert validate_ip_address_or_network("2001:db8::/32") is True
    assert validate_ip_address_or_network("999.999.999.999") is False
    assert validate_ip_address_or_network("not-an-ip") is False


# ============================================================================
# 2. Authentication & RBAC Tests
# ============================================================================

def test_api_key_lifecycle_and_verification():
    sec_mgr = SecurityManager(auth_enabled=True)
    raw_key = sec_mgr.generate_api_key(principal_id="analyst_alice", role=UserRole.OPERATOR)

    assert raw_key.startswith("pw_operator_")

    # Positive verification
    principal = sec_mgr.verify_api_key(raw_key)
    assert principal is not None
    assert principal.principal_id == "analyst_alice"
    assert principal.role == UserRole.OPERATOR
    assert principal.has_role(UserRole.OPERATOR) is True
    assert principal.has_role(UserRole.ADMIN) is False

    # Negative verification
    assert sec_mgr.verify_api_key("pw_invalid_key_12345") is None


def test_bearer_token_lifecycle_expiration_and_revocation():
    sec_mgr = SecurityManager(secret_key="unit-test-secret-key-12345", auth_enabled=True)

    # 1. Valid token
    token = sec_mgr.create_bearer_token(principal_id="fleet_agent_42", role=UserRole.AGENT, ttl_seconds=3600)
    principal = sec_mgr.verify_bearer_token(token)
    assert principal is not None
    assert principal.principal_id == "fleet_agent_42"
    assert principal.role == UserRole.AGENT

    # 2. Revoked token
    sec_mgr.revoke_token(token)
    assert sec_mgr.verify_bearer_token(token) is None

    # 3. Expired token
    expired_token = sec_mgr.create_bearer_token(principal_id="user_old", role=UserRole.VIEWER, ttl_seconds=-10)
    assert sec_mgr.verify_bearer_token(expired_token) is None

    # 4. Tampered token
    tampered = token[:-4] + "AAAA"
    assert sec_mgr.verify_bearer_token(tampered) is None


def test_admin_role_inherits_all_permissions():
    admin = AuthenticatedPrincipal(principal_id="root", role=UserRole.ADMIN)
    assert admin.has_role(UserRole.ADMIN) is True
    assert admin.has_role(UserRole.OPERATOR) is True
    assert admin.has_role(UserRole.AGENT) is True
    assert admin.has_role(UserRole.VIEWER) is True


# ============================================================================
# 3. Application Network Firewall & Rate Limiting Tests
# ============================================================================

def test_ip_firewall_allowlist_and_denylist():
    fw = IPFirewall(
        allowed_cidrs=["10.0.0.0/8", "192.168.1.0/24"],
        denied_ips=["10.0.0.99"],
        enable_allowlist=True,
    )

    # Allowed in subnet
    allowed, _ = fw.is_ip_allowed("10.0.0.1")
    assert allowed is True

    # Explicitly blacklisted despite matching subnet
    allowed, reason = fw.is_ip_allowed("10.0.0.99")
    assert allowed is False
    assert "blacklisted" in reason.lower()

    # Disallowed outside subnet
    allowed, reason = fw.is_ip_allowed("203.0.113.5")
    assert allowed is False
    assert "not in the allowed" in reason.lower()


def test_ip_firewall_fail2ban_brute_force_protection():
    fw = IPFirewall(max_auth_failures=3, ban_duration_seconds=60)
    attacker_ip = "192.168.50.77"

    # 1. Initially allowed
    allowed, _ = fw.is_ip_allowed(attacker_ip)
    assert allowed is True

    # 2. Record 3 failures
    fw.record_auth_failure(attacker_ip)
    fw.record_auth_failure(attacker_ip)
    assert fw.is_ip_allowed(attacker_ip)[0] is True

    fw.record_auth_failure(attacker_ip)

    # 3. Auto-banned on 3rd failure
    allowed, reason = fw.is_ip_allowed(attacker_ip)
    assert allowed is False
    assert "temporarily banned" in reason.lower()


def test_rate_limiter_sliding_window():
    limiter = RateLimiter(requests_per_minute=5, burst_allowance=0)
    client_ip = "10.10.10.10"

    # First 5 requests allowed
    for _ in range(5):
        ok, remaining, retry_after = limiter.check_rate_limit(client_ip)
        assert ok is True
        assert retry_after == 0

    # 6th request blocked
    ok, remaining, retry_after = limiter.check_rate_limit(client_ip)
    assert ok is False
    assert remaining == 0
    assert retry_after > 0


# ============================================================================
# 4. FastAPI Integration & Middleware Hardening
# ============================================================================

def test_firewall_middleware_blocks_blacklisted_ip():
    fw = IPFirewall(denied_ips=["192.168.99.99"])
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc, firewall=fw)
    client = TestClient(app)

    # Request from blocked IP
    res = client.get("/", headers={"X-Forwarded-For": "192.168.99.99"})
    assert res.status_code == 403
    problem = res.json()
    assert problem["error_code"] == "IP_FIREWALL_BLOCKED"
    assert "firewall" in problem["title"].lower()


def test_rate_limiter_middleware_returns_429_problem_details():
    limiter = RateLimiter(requests_per_minute=2, burst_allowance=0)
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc, rate_limiter=limiter)
    client = TestClient(app)

    # Exhaust limit
    client.get("/api/recon/readiness")
    client.get("/api/recon/readiness")

    # 3rd request should hit HTTP 429
    res = client.get("/api/recon/readiness")
    assert res.status_code == 429
    assert "retry-after" in res.headers
    problem = res.json()
    assert problem["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert "too many requests" in problem["title"].lower()


def test_security_headers_and_firewall_tag_present():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    res = client.get("/api/recon/readiness")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["x-security-firewall"] == "PortWatch-Active-Shield"
    assert "default-src 'self'" in res.headers["content-security-policy"]
