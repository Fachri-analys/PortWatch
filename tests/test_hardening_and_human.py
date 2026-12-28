"""Tests for Existing-Module Hardening & Human-Factor Improvements."""
from __future__ import annotations

import os
import time
from pathlib import Path

from fastapi.testclient import TestClient

from portwatch.device_watcher import USBDeviceWatcher
from portwatch.keystroke_shield import KeystrokeShield
from portwatch.retention import prune_old_artifacts
from portwatch.service import PortWatchService
from portwatch.web.app import create_app


def test_keystroke_shield_catches_paced_injection_with_cooldown():
    alerts: list = []
    shield = KeystrokeShield(
        kpm_threshold=900.0,
        cv_threshold=0.15,
        alert_cooldown_sec=15.0,
        on_injection_detected=lambda m: alerts.append(m),
    )
    # 120ms/key = 500 KPM (below 900 KPM, above 25ms avg), but CV ~ 0.0 -> paced BadUSB
    t = 1000.0
    last_metrics = None
    for _ in range(25):
        last_metrics = shield.register_keystroke(custom_time=t)
        t += 0.120

    assert last_metrics is not None
    assert last_metrics.is_paced_injection is True
    assert last_metrics.is_injection_attack is True
    assert last_metrics.cv < 0.15
    # Cooldown prevents alert storm (fires once per 15s burst, not 10+ times)
    assert len(alerts) == 1


def test_device_watcher_uses_lightweight_poll_without_setupapi(monkeypatch):
    calls: list[bool] = []

    def fake_enum(allowlist=None, *, use_mock=False, enrich_setupapi=True):
        calls.append(enrich_setupapi)
        return []

    monkeypatch.setattr("portwatch.device_watcher.enumerate_usb_devices", fake_enum)
    watcher = USBDeviceWatcher(poll_interval_sec=0.05, use_mock=True)
    watcher.start()
    time.sleep(0.12)
    watcher.stop()
    assert len(calls) >= 1
    assert all(flag is False for flag in calls)


def test_honest_runtime_status_and_ui_badges():
    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    rt = client.get("/api/runtime-status").json()
    assert rt["watcher_running"] is False
    assert rt["shield_armed"] is False

    html = client.get("/").text
    assert "PNP: ON-DEMAND" in html
    assert "SHIELD: DRY-RUN" in html
    assert "SOCKET: CONNECTING" in html


def test_retention_prunes_old_reports_and_logs(tmp_path: Path):
    rep = tmp_path / "reports"
    logs = tmp_path / "logs"
    rep.mkdir()
    logs.mkdir()

    active = rep / "active_session"
    active.mkdir()
    for i in range(5):
        d = rep / f"run_{i}"
        d.mkdir()
        ts = time.time() - (i * 100)
        os.utime(d, (ts, ts))

        lf = logs / f"portwatch_{i}.log"
        lf.write_text("log", encoding="utf-8")
        os.utime(lf, (ts, ts))

    res = prune_old_artifacts(rep, logs, max_keep=2, max_age_days=30, exclude_dir=active)
    assert res["removed_reports"] == 3
    assert res["removed_logs"] == 3
    assert active.exists()
    assert len(list(logs.glob("portwatch_*.log"))) == 2


def test_logging_setup_levels_silent_by_default(tmp_path: Path):
    import logging
    from portwatch.logging_setup import setup_logging

    lg_default = setup_logging(tmp_path)
    assert lg_default.handlers[0].level == logging.WARNING

    lg_quiet = setup_logging(tmp_path, quiet=True)
    assert lg_quiet.handlers[0].level == logging.ERROR

    lg_verbose = setup_logging(tmp_path, verbose=True)
    assert lg_verbose.handlers[0].level == logging.DEBUG


def test_usn_reader_and_findings_fleet_ui_controls():
    from portwatch.post_unplug_forensics import read_usn_journal_recent_records

    rows, err = read_usn_journal_recent_records("C:", use_mock=True)
    assert err is None
    assert len(rows) == 1

    svc = PortWatchService(use_mock=True)
    app = create_app(service=svc)
    client = TestClient(app)

    findings_html = client.get("/findings").text
    assert "Deploy Canary" in findings_html
    assert "Check Canary" in findings_html
    assert "DFIR Hunt" in findings_html

    fleet_html = client.get("/fleet").text
    assert "min-width: 135px; white-space: nowrap;" in fleet_html

