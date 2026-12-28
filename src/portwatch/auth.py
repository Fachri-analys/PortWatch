"""Authentication, Authorization & Role-Based Access Control (RBAC) for PortWatch.

Provides:
1. Role Hierarchy (ADMIN, OPERATOR, AGENT, VIEWER)
2. Constant-time API Key and Bearer Token authentication
3. Cryptographically secure HMAC-SHA256 Token generator and validator
4. FastAPI dependencies for role-based endpoint protection
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from fastapi import Depends, Header, Request

from .error_handling import AuthenticationFailedException, PermissionDeniedException

log = logging.getLogger("portwatch.auth")


class UserRole(str, Enum):
    """Access control roles within the PortWatch ecosystem."""

    ADMIN = "admin"        # Full control: quarantine, policy updates, agent enrollment
    OPERATOR = "operator"  # Security analyst: run scans, validate controls, view all findings
    AGENT = "agent"        # Headless endpoint agent: send heartbeats and telemetry events
    VIEWER = "viewer"      # Read-only audit view: dashboards and reports


@dataclass
class AuthenticatedPrincipal:
    """Represents an authenticated entity in the system."""

    principal_id: str
    role: UserRole
    auth_method: str = "api_key"
    metadata: Optional[dict] = None

    def has_role(self, *required_roles: UserRole) -> bool:
        if self.role == UserRole.ADMIN:
            return True  # Admin inherits all permissions
        return self.role in required_roles


class SecurityManager:
    """Manages API Keys, Signed Bearer Tokens, and RBAC policies."""

    def __init__(
        self,
        secret_key: Optional[str] = None,
        auth_enabled: Optional[bool] = None,
    ):
        # Master secret for HMAC-SHA256 token signing
        self.secret_key = secret_key or os.getenv("PORTWATCH_SECRET_KEY", secrets.token_hex(32))
        # Authentication mode flag
        if auth_enabled is None:
            self.auth_enabled = os.getenv("PORTWATCH_AUTH_ENABLED", "0") in ("1", "true", "yes")
        else:
            self.auth_enabled = auth_enabled

        # In-memory API key store: hashed_key -> (principal_id, role)
        self._api_keys: dict[str, tuple[str, UserRole]] = {}
        # Revoked token tracking
        self._revoked_tokens: set[str] = set()

        # Seed a default admin key if auth is explicitly enabled
        self._seed_default_keys()

    def _hash_key(self, raw_key: str) -> str:
        """Computes a SHA-256 hash of an API key for safe storage and lookup."""
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def _seed_default_keys(self) -> None:
        """Seeds configured API keys from environment or defaults."""
        admin_key = os.getenv("PORTWATCH_ADMIN_API_KEY", "pw_admin_secret_key_default")
        self.register_api_key(admin_key, principal_id="sysadmin", role=UserRole.ADMIN)

    def register_api_key(self, raw_key: str, principal_id: str, role: UserRole) -> str:
        """Registers a new API key with an assigned role."""
        hashed = self._hash_key(raw_key)
        self._api_keys[hashed] = (principal_id, role)
        log.debug("Registered API key for principal '%s' with role '%s'.", principal_id, role.value)
        return raw_key

    def generate_api_key(self, principal_id: str, role: UserRole, prefix: str = "pw") -> str:
        """Generates a high-entropy, random API key and registers it."""
        random_suffix = secrets.token_urlsafe(24)
        raw_key = f"{prefix}_{role.value}_{random_suffix}"
        self.register_api_key(raw_key, principal_id, role)
        return raw_key

    def verify_api_key(self, raw_key: str) -> Optional[AuthenticatedPrincipal]:
        """Validates an API key using constant-time hash comparison."""
        hashed_input = self._hash_key(raw_key)
        for stored_hash, (pid, role) in self._api_keys.items():
            if hmac.compare_digest(stored_hash, hashed_input):
                return AuthenticatedPrincipal(principal_id=pid, role=role, auth_method="api_key")
        return None

    def create_bearer_token(
        self, principal_id: str, role: UserRole, ttl_seconds: int = 3600
    ) -> str:
        """Creates a signed HMAC-SHA256 URL-safe token containing claims and expiry."""
        expires_at = int(time.time()) + ttl_seconds
        payload = {
            "sub": principal_id,
            "role": role.value,
            "exp": expires_at,
            "jti": secrets.token_hex(8),
        }
        payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(payload_bytes).decode("utf-8").rstrip("=")

        signature = hmac.new(
            self.secret_key.encode("utf-8"),
            b64_payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        return f"{b64_payload}.{signature}"

    def verify_bearer_token(self, token: str) -> Optional[AuthenticatedPrincipal]:
        """Validates the signature, expiration, and revocation status of a Bearer token."""
        if token in self._revoked_tokens:
            return None

        try:
            parts = token.split(".")
            if len(parts) != 2:
                return None
            b64_payload, signature = parts

            # Verify signature with constant-time comparison
            expected_sig = hmac.new(
                self.secret_key.encode("utf-8"),
                b64_payload.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()

            if not hmac.compare_digest(signature, expected_sig):
                return None

            # Decode payload
            padded = b64_payload + "=" * (-len(b64_payload) % 4)
            payload_data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))

            # Check expiration
            if time.time() > payload_data.get("exp", 0):
                return None

            return AuthenticatedPrincipal(
                principal_id=payload_data["sub"],
                role=UserRole(payload_data["role"]),
                auth_method="bearer_token",
            )
        except Exception as exc:
            log.debug("Bearer token verification error: %s", exc)
            return None

    def revoke_token(self, token: str) -> None:
        """Revokes an active Bearer token."""
        self._revoked_tokens.add(token)

    def authenticate_request(
        self,
        authorization: Optional[str] = None,
        x_api_key: Optional[str] = None,
    ) -> Optional[AuthenticatedPrincipal]:
        """Resolves identity from Authorization Bearer header or X-API-Key header."""
        # Check X-API-Key header
        if x_api_key:
            principal = self.verify_api_key(x_api_key)
            if principal:
                return principal

        # Check Authorization header (Bearer or ApiKey)
        if authorization:
            parts = authorization.split(" ", 1)
            if len(parts) == 2:
                scheme, credential = parts
                scheme_lower = scheme.lower()
                if scheme_lower == "bearer":
                    principal = self.verify_bearer_token(credential)
                    if principal:
                        return principal
                elif scheme_lower in ("apikey", "key"):
                    principal = self.verify_api_key(credential)
                    if principal:
                        return principal

        return None


# Global singleton instance for easy configuration
default_security_manager = SecurityManager()


def get_current_principal(
    request: Request,
    authorization: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
) -> AuthenticatedPrincipal:
    """FastAPI dependency to extract and verify the current authenticated principal."""
    sec_mgr: SecurityManager = getattr(request.app.state, "security_manager", default_security_manager)

    # If auth is globally disabled (e.g. standalone local desktop mode), grant Local Admin
    if not sec_mgr.auth_enabled:
        return AuthenticatedPrincipal(
            principal_id="local_operator",
            role=UserRole.ADMIN,
            auth_method="local_bypass",
        )

    principal = sec_mgr.authenticate_request(authorization, x_api_key)
    if not principal:
        cookie_token = request.cookies.get("portwatch_token")
        if cookie_token:
            principal = sec_mgr.verify_bearer_token(cookie_token)
    if not principal:
        raise AuthenticationFailedException("Authentication required. Please provide a valid Bearer token or X-API-Key.")

    return principal


def require_role(*allowed_roles: UserRole) -> Callable:
    """Dependency factory that enforces minimum role requirements on an endpoint."""

    def role_checker(principal: AuthenticatedPrincipal = Depends(get_current_principal)) -> AuthenticatedPrincipal:
        if not principal.has_role(*allowed_roles):
            raise PermissionDeniedException(
                f"Role '{principal.role.value}' is not authorized to access this resource. "
                f"Required: {[r.value for r in allowed_roles]}."
            )
        return principal

    return role_checker
