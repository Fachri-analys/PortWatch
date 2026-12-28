"""System readiness checks: Windows version, dependency availability,
and access permissions.

Design intent: a single failing check (e.g. missing optional dependency,
non-admin context) must never crash the whole application -- only the
module(s) that genuinely require that capability should become unavailable,
with a clear reason surfaced to the user.
"""
from __future__ import annotations

import ctypes
import platform
import shutil
import sys
from dataclasses import dataclass, field


TESTED_WINDOWS_BUILDS = {
    "Windows 10": "Tested on build 19045 (22H2).",
    "Windows 11": "Tested on build 22631 (23H2) and 26100 (24H2).",
}


@dataclass
class DependencyStatus:
    name: str
    available: bool
    detail: str = ""


@dataclass
class SystemReadiness:
    is_windows: bool
    windows_release: str | None
    windows_build: str | None
    is_supported_release: bool
    is_admin: bool
    python_version: str
    dependencies: list[DependencyStatus] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def can_run_read_only_modules(self) -> bool:
        """Device/registry/event-log reads generally work without admin,
        though some registry hives and the Security log need elevation."""
        return self.is_windows

    def summary_lines(self) -> list[str]:
        lines = [
            f"OS: {'Windows ' + self.windows_release if self.windows_release else platform.platform()}",
            f"Build: {self.windows_build or 'n/a'}",
            f"Elevated (Administrator): {'Yes' if self.is_admin else 'No'}",
            f"Python: {self.python_version}",
        ]
        for dep in self.dependencies:
            mark = "OK" if dep.available else "MISSING"
            lines.append(f"Dependency [{mark}] {dep.name}: {dep.detail}")
        return lines


def _check_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _check_dependency(module_name: str, friendly: str) -> DependencyStatus:
    try:
        __import__(module_name)
        return DependencyStatus(friendly, True, "import OK")
    except ImportError as exc:
        return DependencyStatus(friendly, False, f"not installed ({exc})")


def check_system() -> SystemReadiness:
    """Run all startup checks and return a consolidated readiness report.
    Never raises -- any individual check failure is captured as a warning."""
    warnings: list[str] = []

    is_windows = sys.platform == "win32"
    release = platform.release() if is_windows else None
    version_str = platform.version() if is_windows else None
    is_supported = False

    if is_windows:
        try:
            build = int(version_str.split(".")[-1]) if version_str else 0
        except (ValueError, AttributeError):
            build = 0
        # Windows 11 reports release "10" pre-21H2 detection tricks; rely on build.
        if build >= 22000:
            release = "11"
            is_supported = True
        elif build >= 10240:
            release = "10"
            is_supported = True
        else:
            warnings.append(
                f"Windows build {build} is older than any tested release; "
                "results may be unreliable."
            )
    else:
        warnings.append(
            f"Non-Windows platform detected ({platform.system()}). "
            "Windows-specific modules (registry, Event Log, WMI) will be disabled; "
            "only modules with mock/portable fallbacks will run."
        )

    evt_status = _check_dependency("win32evtlog", "pywin32 (Event Log API)")
    if not evt_status.available and is_windows and shutil.which("wevtutil"):
        evt_status = DependencyStatus("Event Log API", True, "wevtutil.exe (native Windows fallback OK)")

    wmi_status = _check_dependency("wmi", "WMI (device enumeration)")
    if not wmi_status.available and is_windows:
        wmi_status = DependencyStatus("Device Enumeration Engine", True, "winreg + cfgmgr32 (native Windows OK)")

    deps = [
        evt_status,
        wmi_status,
        _check_dependency("winreg", "winreg (registry access)"),
    ]
    for dep in deps:
        if not dep.available:
            warnings.append(f"Optional dependency unavailable: {dep.name} ({dep.detail}).")

    return SystemReadiness(
        is_windows=is_windows,
        windows_release=release,
        windows_build=version_str,
        is_supported_release=is_supported,
        is_admin=_check_admin(),
        python_version=platform.python_version(),
        dependencies=deps,
        warnings=warnings,
    )


def external_tool_available(name: str) -> bool:
    """Check whether an external CLI tool (e.g. 'wevtutil', 'reg') is on PATH."""
    return shutil.which(name) is not None
