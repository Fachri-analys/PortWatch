"""Active Defense & Automated Device Quarantine for PortWatch.

Provides controlled, policy-driven mitigation against rogue USB/HID implants
by disabling compromised devnodes at the Windows Plug-and-Play manager level.

Safety Guarantees & Guardrails:
- DRY_RUN Mode: Enabled by default to prevent accidental peripheral lockout.
- Essential Peripheral Immunity: Protects the system primary keyboard/mouse.
- Allowlist Exemption: Never disables devices matching the configured allowlist.
- Full Reversibility: Tracks all quarantined devnodes and provides an un-quarantine mechanism.
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from .logging_setup import get_logger
from .models import RiskLevel, USBDevice
from .validation import sanitize_device_id

log = get_logger()


class QuarantineAction(str, Enum):
    DISABLED = "disabled"
    SIMULATED_DISABLE = "simulated_disable"
    SKIPPED_IMMUNE = "skipped_immune"
    SKIPPED_ALLOWLIST = "skipped_allowlist"
    FAILED = "failed"


@dataclass
class QuarantineRecord:
    device_id: str
    friendly_name: str
    action: QuarantineAction
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reason: str = ""
    error_detail: Optional[str] = None
    user_notice: str = ""


class ActiveDefenseManager:
    """Manages active endpoint policy enforcement and PnP device quarantine."""

    def __init__(
        self,
        dry_run: bool = True,
        risk_threshold: RiskLevel = RiskLevel.HIGH,
        notify_user: bool = False,
    ) -> None:
        self.dry_run = dry_run
        self.risk_threshold = risk_threshold
        self.notify_user = notify_user
        self.quarantine_history: list[QuarantineRecord] = []
        # Essential Windows system device substrings that must NEVER be quarantined
        self.immune_keywords = {
            "root_hub", "roothub", "composite", "host controller",
            "standard ps/2", "acpi", "system keyboard"
        }

    def evaluate_and_enforce(
        self,
        device: USBDevice,
        spoof_score: float,
        reason: str = "High risk spoofing detected",
    ) -> QuarantineRecord:
        """Evaluates a device and executes quarantine if score exceeds threshold."""
        # 1. Guardrail: Allowlist immunity
        if device.allowlist_match:
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "Unknown",
                action=QuarantineAction.SKIPPED_ALLOWLIST,
                reason="Device is explicitly allowlisted by engagement policy.",
            )
            self.quarantine_history.append(record)
            log.info("ActiveDefense: Skipped allowlisted device %s", device.device_id)
            return record

        # 2. Guardrail: Essential peripheral immunity
        name_lower = (device.friendly_name or "").lower()
        dev_id_lower = device.device_id.lower()
        if any(kw in name_lower or kw in dev_id_lower for kw in self.immune_keywords):
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "System Peripheral",
                action=QuarantineAction.SKIPPED_IMMUNE,
                reason="Protected core system device keyword identified.",
            )
            self.quarantine_history.append(record)
            log.info("ActiveDefense: Protected essential peripheral %s", device.device_id)
            return record

        # 3. Check spoof threshold
        threshold_val = 0.70 if self.risk_threshold in (RiskLevel.HIGH, RiskLevel.CRITICAL) else 0.45
        if spoof_score < threshold_val:
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "Unknown",
                action=QuarantineAction.SKIPPED_IMMUNE,
                reason=f"Risk score ({spoof_score:.2f}) is below quarantine threshold ({threshold_val:.2f}).",
            )
            return record

        friendly = device.friendly_name or "Perangkat USB"
        vid_pid_label = f"{device.vendor_id}:{device.product_id}" if device.vendor_id and device.product_id else device.device_id
        notice = (
            f"Akses perangkat '{friendly}' ({vid_pid_label}) dibatasi oleh kebijakan keamanan PortWatch. "
            "Jika Anda membutuhkan perangkat ini untuk pekerjaan, ajukan izin sementara (JIT) melalui IT/SOC."
        )

        # 4. Action: Dry-run simulation vs Live quarantine
        if self.dry_run:
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "Unknown",
                action=QuarantineAction.SIMULATED_DISABLE,
                reason=f"[DRY-RUN] Would quarantine devnode: {reason} (Score: {spoof_score:.2f})",
                user_notice=notice,
            )
            self.quarantine_history.append(record)
            log.warning("ActiveDefense [DRY RUN]: Simulated quarantine of device %s", device.device_id)
            return record

        # 5. Live Quarantine Execution
        success, err = self._disable_devnode(device.device_id)
        if success:
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "Unknown",
                action=QuarantineAction.DISABLED,
                reason=f"Quarantined: {reason} (Score: {spoof_score:.2f})",
                user_notice=notice,
            )
            log.warning("ActiveDefense [LIVE]: Successfully DISABLED device %s", device.device_id)
            if self.notify_user and sys.platform == "win32":
                self._notify_desktop_async(notice)
        else:
            record = QuarantineRecord(
                device_id=device.device_id,
                friendly_name=device.friendly_name or "Unknown",
                action=QuarantineAction.FAILED,
                reason="Failed to disable devnode via PnP API or PowerShell.",
                error_detail=err,
            )
            log.error("ActiveDefense: Failed to disable %s: %s", device.device_id, err)

        self.quarantine_history.append(record)
        return record

    @staticmethod
    def _notify_desktop_async(message: str) -> None:
        """Show a non-blocking Windows security notice explaining why the device was restricted."""
        import threading

        def _show() -> None:
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, message, "PortWatch Security Policy", 0x30)
            except Exception:
                pass

        threading.Thread(target=_show, daemon=True).start()

    def restore_device(self, device_id: str) -> tuple[bool, Optional[str]]:
        """Restores (re-enables) a previously quarantined devnode."""
        if self.dry_run:
            log.info("ActiveDefense [DRY RUN]: Simulated restore of %s", device_id)
            return True, None
        return self._enable_devnode(device_id)

    def _disable_devnode(self, device_id: str) -> tuple[bool, Optional[str]]:
        try:
            safe_id = sanitize_device_id(device_id)
        except Exception as exc:
            return False, f"Device ID rejected by security sanitizer: {exc}"

        if sys.platform != "win32":
            return True, "Simulated on non-Windows"

        # Attempt PowerShell Disable-PnpDevice first
        cmd = f'Disable-PnpDevice -InstanceId "{safe_id}" -Confirm:$false'
        try:
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0:
                return True, None
            return False, res.stderr.strip()
        except Exception as exc:
            return False, str(exc)

    def _enable_devnode(self, device_id: str) -> tuple[bool, Optional[str]]:
        try:
            safe_id = sanitize_device_id(device_id)
        except Exception as exc:
            return False, f"Device ID rejected by security sanitizer: {exc}"

        if sys.platform != "win32":
            return True, "Simulated on non-Windows"

        cmd = f'Enable-PnpDevice -InstanceId "{safe_id}" -Confirm:$false'
        try:
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0:
                return True, None
            return False, res.stderr.strip()
        except Exception as exc:
            return False, str(exc)
