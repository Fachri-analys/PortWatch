"""Tests verifying CLI (PortWatchApp) and Web UI (PortWatchService) feature parity."""
from __future__ import annotations

from pathlib import Path

from portwatch.menu import MENU_TEXT, PortWatchApp


def test_cli_menu_includes_all_production_parity_options():
    for num in range(1, 22):
        assert f"{num})" in MENU_TEXT
    assert "Exfiltration" in MENU_TEXT
    assert "Deep Forensics" in MENU_TEXT
    assert "Storyline" in MENU_TEXT
    assert "Allowlist Advisor" in MENU_TEXT
    assert "Canary Tripwire" in MENU_TEXT
    assert "Artifact Hunt" in MENU_TEXT


def test_cli_mock_end_to_end_parity_workflow(tmp_path: Path, monkeypatch):
    app = PortWatchApp(use_mock=True)
    app.output_dir = tmp_path

    inputs = iter(["", "", "d", "c"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(inputs))

    app.run_usb_recon()
    app.run_hid_assessment()
    app.run_exfiltration_analysis()
    app.run_deep_forensics()
    app.show_storyline_and_playbook()
    app.show_allowlist_advisor()
    app.run_artifact_hunt()
    app.manage_canary_tripwire()
    app.manage_canary_tripwire()

    assert len(app.session.devices) >= 1
    assert len(app.session.findings) >= 1
    assert len(app.canary_records) == 1
