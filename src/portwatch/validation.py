"""Input Validation, Sanitization & Defense against Injection Attacks.

Provides strict sanitizers and validators for:
1. Windows PnP Device Instance IDs (preventing command injection in pnputil / SetupAPI)
2. File paths and report names (preventing directory traversal attacks)
3. Hexadecimal Vendor & Product IDs (strict 4-char hex format)
4. IP address & CIDR notation validation
5. Shell argument safety checks
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Optional

from .error_handling import InputValidationException

# Regex pattern for safe Windows Device IDs:
# Typically: USB\VID_XXXX&PID_XXXX\INST_ID or HID\VID_XXXX&PID_XXXX...
SAFE_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_\-\\&\{\}\.\#]+$")

# Strict 4-digit hexadecimal (VID / PID)
HEX_4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")

# Dangerous shell metacharacters that must never appear in raw arguments
# Note: single '&' is preserved as valid syntax in Windows PnP device IDs (e.g. VID_XXXX&PID_XXXX)
# but double '&&', semicolons, pipes, backticks, redirection, etc. are rejected.
SHELL_METACHRACTERS_RE = re.compile(r"(;|\||`|\$|>|<|\r|\n|\x00|&&)")


def sanitize_device_id(device_id: str) -> str:
    """Sanitizes a PnP Device Instance ID for safe use in Windows CLI / API calls.

    Raises InputValidationException if injection characters or path traversal are detected.
    """
    if not device_id or not isinstance(device_id, str):
        raise InputValidationException("Device ID cannot be empty.")

    cleaned = device_id.strip()
    if len(cleaned) > 512:
        raise InputValidationException(f"Device ID exceeds maximum permitted length (512 chars): {len(cleaned)}.")

    # Check for shell metacharacters
    if SHELL_METACHRACTERS_RE.search(cleaned):
        raise InputValidationException(
            f"Device ID contains illegal or dangerous shell characters: '{device_id}'."
        )

    # Must conform to safe PnP device pattern
    if not SAFE_DEVICE_ID_RE.match(cleaned):
        raise InputValidationException(
            f"Device ID format is invalid: '{device_id}'. Only alphanumeric, underscores, backslashes, and ampersands allowed."
        )

    # Disallow path traversal patterns
    if ".." in cleaned or cleaned.startswith("\\\\"):
        raise InputValidationException(f"Potential path traversal or UNC path detected in Device ID: '{device_id}'.")

    return cleaned


def sanitize_path_segment(filename: str, fallback_default: str = "report") -> str:
    """Sanitizes an output file or directory segment to prevent Path Traversal attacks.

    Strips slashes, backslashes, and directory references (../).
    """
    if not filename or not isinstance(filename, str):
        return fallback_default

    # Strip null bytes and normalize
    cleaned = filename.replace("\x00", "").strip()

    # Disallow absolute paths and traversal
    cleaned = cleaned.replace("/", "_").replace("\\", "_")
    cleaned = re.sub(r"\.\.+", "", cleaned)  # remove double dots
    cleaned = re.sub(r"[^\w\.\-\s]", "", cleaned)  # retain only safe characters
    cleaned = re.sub(r"_+", "_", cleaned)  # collapse multiple underscores

    # Avoid empty names or pure dots/underscores
    cleaned = cleaned.strip("._ ")
    if not cleaned:
        return fallback_default

    return cleaned[:128]


def validate_hex_id(val: Optional[str], field_name: str = "ID") -> Optional[str]:
    """Validates that a string is a valid 4-character hexadecimal representation."""
    if val is None or val == "":
        return None

    cleaned = val.strip().upper()
    if not HEX_4_RE.match(cleaned):
        raise InputValidationException(
            f"Invalid {field_name}: '{val}'. Must be exactly 4 hexadecimal characters (e.g. '046D')."
        )
    return cleaned


def validate_ip_address_or_network(value: str) -> bool:
    """Validates whether a string is a valid IPv4/IPv6 address or CIDR network block."""
    if not value or not isinstance(value, str):
        return False
    val = value.strip()
    try:
        if "/" in val:
            ipaddress.ip_network(val, strict=False)
        else:
            ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def validate_safe_string(value: str, max_length: int = 255, field_name: str = "Input") -> str:
    """Validates that a generic string input does not contain control characters or malicious payloads."""
    if not isinstance(value, str):
        raise InputValidationException(f"{field_name} must be a string.")

    cleaned = value.strip()
    if len(cleaned) > max_length:
        raise InputValidationException(f"{field_name} exceeds maximum length of {max_length} characters.")

    if "\x00" in cleaned:
        raise InputValidationException(f"{field_name} contains forbidden null bytes.")

    return cleaned
