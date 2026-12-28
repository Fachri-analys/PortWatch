"""Structured, minimal-noise logging for PortWatch.

Design goals (per project requirements):
  - Silent by default: only important status, necessary progress, results, and
    relevant errors reach the console.
  - No debug prints, no banner spam, no repeated logging of the same event.
  - File log keeps full detail (DEBUG) for post-hoc review; console stays terse
    (INFO and above, single-line format).
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path


class _DedupFilter(logging.Filter):
    """Drops a console record if the identical message was just emitted."""

    def __init__(self) -> None:
        super().__init__()
        self._last: str | None = None

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        if msg == self._last:
            return False
        self._last = msg
        return True


def setup_logging(
    log_dir: Path,
    *,
    verbose: bool = False,
    quiet: bool = False,
) -> logging.Logger:
    """Configure the 'portwatch' logger.

    Console handler: WARNING+ by default (ERROR+ if quiet, DEBUG if verbose),
    terse, deduplicated.
    File handler: DEBUG+, full detail, rotated per run via timestamped name.
    """
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("portwatch")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    logger.propagate = False

    console = logging.StreamHandler(stream=sys.stdout)
    if verbose:
        console.setLevel(logging.DEBUG)
    elif quiet:
        console.setLevel(logging.ERROR)
    else:
        console.setLevel(logging.WARNING)
    console.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
    console.addFilter(_DedupFilter())
    logger.addHandler(console)

    from datetime import datetime

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_handler = logging.FileHandler(log_dir / f"portwatch_{ts}.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    logger.addHandler(file_handler)

    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger("portwatch")
