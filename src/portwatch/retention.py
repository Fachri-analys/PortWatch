"""Artifact & Log Retention Policy for PortWatch.

Prevents unbounded disk growth in `reports/` and `logs/` by keeping at most
`max_keep` newest items and pruning items older than `max_age_days`.
"""
from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Optional

from .logging_setup import get_logger

log = get_logger()


def _prune_entries(
    entries: list[Path],
    *,
    max_keep: int,
    max_age_days: int,
    is_dir: bool,
) -> int:
    if not entries:
        return 0
    cutoff = time.time() - (max_age_days * 86400)
    # Sort newest first by mtime
    sorted_items = sorted(entries, key=lambda p: p.stat().st_mtime, reverse=True)
    removed = 0
    for idx, item in enumerate(sorted_items):
        try:
            too_many = idx >= max_keep
            too_old = item.stat().st_mtime < cutoff
            if too_many or too_old:
                if is_dir:
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
                removed += 1
        except OSError as exc:
            log.debug("Retention skip %s: %s", item, exc)
    return removed


def prune_old_artifacts(
    reports_dir: Path,
    logs_dir: Path,
    *,
    max_keep: int = 50,
    max_age_days: int = 30,
    exclude_dir: Optional[Path] = None,
) -> dict[str, int]:
    """Prune stale report directories and `portwatch_*.log` files safely."""
    removed_reports = 0
    removed_logs = 0

    if reports_dir.exists():
        ex_res = exclude_dir.resolve() if exclude_dir else None
        report_dirs = [
            p for p in reports_dir.iterdir()
            if p.is_dir() and (ex_res is None or p.resolve() != ex_res)
        ]
        removed_reports = _prune_entries(
            report_dirs, max_keep=max_keep, max_age_days=max_age_days, is_dir=True
        )

    if logs_dir.exists():
        log_files = [p for p in logs_dir.glob("portwatch_*.log") if p.is_file()]
        removed_logs = _prune_entries(
            log_files, max_keep=max_keep, max_age_days=max_age_days, is_dir=False
        )

    if removed_reports or removed_logs:
        log.info(
            "Retention: Pruned %d old report folder(s) and %d old log file(s).",
            removed_reports, removed_logs,
        )
    return {"removed_reports": removed_reports, "removed_logs": removed_logs}
