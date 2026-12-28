import json

from portwatch import rules


def test_empty_ruleset_is_empty():
    assert rules.RuleSet().is_empty is True


def test_missing_file_returns_empty_ruleset(tmp_path):
    result = rules.load_rules(tmp_path / "nope.json")
    assert result.is_empty is True


def test_malformed_json_returns_empty_ruleset(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not valid")
    result = rules.load_rules(path)
    assert result.is_empty is True


def test_non_object_top_level_returns_empty(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]")
    result = rules.load_rules(path)
    assert result.is_empty is True


def test_full_valid_ruleset_loaded(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "security_baseline": {"autorun_nodrivetype": 255},
        "hid_known_programmable_hardware": {"DEAD:BEEF": "Internal Board"},
        "usb_allowlist": ["046D:C52B"],
    }))
    result = rules.load_rules(path)
    assert result.security_baseline == {"autorun_nodrivetype": 255}
    assert result.hid_known_programmable_hardware == {("DEAD", "BEEF"): "Internal Board"}
    assert result.usb_allowlist == ["046D:C52B"]
    assert result.is_empty is False


def test_partial_ruleset_missing_keys_default_empty(tmp_path):
    path = tmp_path / "partial.json"
    path.write_text(json.dumps({"usb_allowlist": ["046D:C52B"]}))
    result = rules.load_rules(path)
    assert result.security_baseline == {}
    assert result.hid_known_programmable_hardware == {}
    assert result.usb_allowlist == ["046D:C52B"]


def test_malformed_hid_key_skipped_not_fatal(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "hid_known_programmable_hardware": {"not-a-vidpid-key": "X", "DEAD:BEEF": "Good"},
    }))
    result = rules.load_rules(path)
    assert result.hid_known_programmable_hardware == {("DEAD", "BEEF"): "Good"}


def test_wrong_type_security_baseline_ignored(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"security_baseline": "not an object"}))
    result = rules.load_rules(path)
    assert result.security_baseline == {}


def test_wrong_type_allowlist_ignored(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"usb_allowlist": "not a list"}))
    result = rules.load_rules(path)
    assert result.usb_allowlist == []


def test_allowlist_with_non_string_entries_ignored(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"usb_allowlist": [1, 2, 3]}))
    result = rules.load_rules(path)
    assert result.usb_allowlist == []


def test_write_example_rules_produces_loadable_file(tmp_path):
    path = rules.write_example_rules(tmp_path / "example.json")
    assert path.exists()
    result = rules.load_rules(path)
    assert result.is_empty is False
    assert "autorun_nodrivetype" in result.security_baseline


def test_ruleset_feeds_directly_into_security_control_validation(tmp_path):
    from portwatch import security_control_validation as scv
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"security_baseline": {"autorun_nodrivetype": 0x95}}))
    ruleset = rules.load_rules(path)
    # off-Windows this is UNAVAILABLE regardless of baseline, but the call
    # must accept the ruleset's baseline dict without raising.
    result = scv.check_autorun_policy(baseline=ruleset.security_baseline)
    assert result.control_name == "Autorun/Autoplay restriction"


def test_ruleset_feeds_directly_into_hid_assessment(tmp_path):
    from portwatch import hid_assessment
    from portwatch.models import USBDevice
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"hid_known_programmable_hardware": {"DEAD:BEEF": "Internal Board"}}))
    ruleset = rules.load_rules(path)
    device = USBDevice(
        device_id="USB\\VID_DEAD&PID_BEEF\\X", vendor_id="DEAD", product_id="BEEF",
        friendly_name="Custom Board", manufacturer="Internal", serial_number="X",
        has_stable_serial=True, device_class="x", first_connected=None, last_connected=None, is_hid=True,
    )
    findings = hid_assessment.assess_hid_devices([device], custom_programmable_hardware=ruleset.hid_known_programmable_hardware)
    assert any("Internal Board" in f.title for f in findings)
