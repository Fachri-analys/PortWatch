"""Centralized path resolution for source and frozen (.exe) execution."""
from __future__ import annotations

import sys
from pathlib import Path


def get_runtime_dir() -> Path:
    """Writable base directory for logs/, reports/, and portwatch.db.

    When running as a PyInstaller frozen .exe, resolves to the folder
    containing the .exe so outputs persist next to the executable instead
    of inside the temporary _MEIPASS extraction directory.
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def get_bundle_dir() -> Path:
    """Read-only base directory for bundled package resources (web templates/static)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[1]
