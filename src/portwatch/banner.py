"""PortWatch ASCII Art Banner & Visual Branding Module for CLI.

Uses 100% standard ASCII art (CP1252 and UTF-8 safe) to guarantee clean,
unbroken rendering across all Windows shells, CMD, PowerShell, and terminal emulators.
"""
from __future__ import annotations

import sys

# High-contrast, 100% standard ASCII art banner (zero encoding errors on cp1252/cmd/powershell)
ASCII_BANNER = r"""
  _____           _ __          __  _         _     
 |  __ \         | |\ \        / / | |       | |    
 | |__) |__  _ __| |_ \ \  /\  / /__| |_  ___ | |__  
 |  ___/ _ \| '__| __| \ \/  \/ / _ \ __|/ __|| '_ \ 
 | |  | (_) | |  | |_   \  /\  / (_| | |_| (__ | | | |
 |_|   \___/|_|   \__|   \/  \/ \__,_|\__|\___||_| |_|
"""

SUBTITLE_LINE = "  [ P O R T W A T C H  |  Next-Gen USB/HID Threat Defense & Forensics ]"
METADATA_LINE = "  Version 2.1.0 | Enterprise Edition | Real-Time PnP Watcher | Active Shield"
DIVIDER = "  " + "=" * 76


def get_banner_text(use_color: bool = True) -> str:
    """Returns the formatted ASCII banner with metadata."""
    # ANSI escape sequences for vibrant terminal rendering
    CYAN = "\033[96m" if use_color else ""
    BLUE = "\033[94m" if use_color else ""
    BOLD = "\033[1m" if use_color else ""
    GRAY = "\033[90m" if use_color else ""
    GREEN = "\033[92m" if use_color else ""
    RESET = "\033[0m" if use_color else ""

    banner = f"{CYAN}{BOLD}{ASCII_BANNER}{RESET}"
    divider = f"{GRAY}{DIVIDER}{RESET}"
    sub = f"{BOLD}{BLUE}{SUBTITLE_LINE}{RESET}"
    meta = f"{GREEN}{METADATA_LINE}{RESET}"

    return f"\n{banner}{divider}\n{sub}\n{meta}\n{divider}\n"


_banner_displayed = False


def display_cli_banner(force: bool = False) -> None:
    """Prints the official PortWatch ASCII banner to stdout safely (only once per run)."""
    global _banner_displayed
    if _banner_displayed and not force:
        return
    _banner_displayed = True

    # Ensure stdout handles encoding gracefully on older Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:
            pass

    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    try:
        print(get_banner_text(use_color=is_tty))
    except Exception:
        # Failsafe plain print without ANSI
        print(get_banner_text(use_color=False))
