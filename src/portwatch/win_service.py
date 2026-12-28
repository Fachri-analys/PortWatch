"""Production Packaging & Windows Service Deployment Helpers.

Generates clean sc.exe commands for running PortWatchFleetAgent as an
auto-starting Windows Service without a visible console window.
"""
from __future__ import annotations

from pathlib import Path


def generate_windows_service_commands(
    exe_or_python_cmd: str,
    *,
    server_url: str = "http://127.0.0.1:8000",
    enroll_token: str = "DEFAULT_CORP_ENROLL_TOKEN",
    service_name: str = "PortWatchAgent",
) -> dict[str, str]:
    """Return sc.exe create/start/stop/delete commands for Windows Service deployment."""
    bin_path = f'{exe_or_python_cmd} --agent --server-url "{server_url}" --enroll-token "{enroll_token}"'
    return {
        "install": f'sc.exe create {service_name} binPath= "{bin_path}" start= auto DisplayName= "PortWatch Endpoint Security Agent"',
        "start": f"sc.exe start {service_name}",
        "stop": f"sc.exe stop {service_name}",
        "delete": f"sc.exe delete {service_name}",
    }


def generate_pyinstaller_build_command(root_dir: Path | None = None) -> str:
    """Return the exact PyInstaller command to build standalone Windows binaries."""
    base = root_dir or Path(".")
    return (
        f'pyinstaller --noconfirm --onefile --name portwatch '
        f'--add-data "{base / "src" / "portwatch" / "web"};portwatch/web" '
        f'--paths "{base / "src"}" "{base / "main.py"}"'
    )
