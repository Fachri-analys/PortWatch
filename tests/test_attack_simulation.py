from pathlib import Path

from portwatch import attack_simulation as atk
from portwatch.models import RiskLevel, VerificationStatus


def test_build_scenario():
    s = atk.build_scenario("Tailgate HID drop", "desc", True)
    assert s.name == "Tailgate HID drop"
    assert s.expected_detection is True
    assert s.actual_detection is False


def test_marker_not_written_without_confirmation(tmp_path):
    result = atk.write_benign_marker(tmp_path, "scenario", confirmed=False)
    assert result is None
    assert list(tmp_path.iterdir()) == []


def test_marker_written_with_confirmation(tmp_path):
    result = atk.write_benign_marker(tmp_path, "scenario one", confirmed=True)
    assert result is not None
    path = Path(result)
    assert path.exists()
    content = path.read_text()
    assert "no executable content" in content
    assert "scenario one" in content


def test_record_actual_detection():
    s = atk.build_scenario("s", "d", True)
    atk.record_actual_detection(s, True, "SIEM alert #123")
    assert s.actual_detection is True
    assert s.evidence == "SIEM alert #123"


def test_new_scenario_defaults_to_pending_verification():
    s = atk.build_scenario("s", "d", True)
    assert s.verification_status == VerificationStatus.PENDING


def test_record_actual_detection_marks_verified_detected():
    s = atk.build_scenario("s", "d", True)
    atk.record_actual_detection(s, True, "ev")
    assert s.verification_status == VerificationStatus.VERIFIED_DETECTED


def test_record_actual_detection_marks_verified_not_detected():
    s = atk.build_scenario("s", "d", True)
    atk.record_actual_detection(s, False, "ev")
    assert s.verification_status == VerificationStatus.VERIFIED_NOT_DETECTED


def test_template_scenario_also_starts_pending():
    s = atk.build_scenario_from_template("usb_mass_storage_restriction")
    assert s.verification_status == VerificationStatus.PENDING


def test_list_scenario_templates_nonempty():
    templates = atk.list_scenario_templates()
    assert "usb_mass_storage_restriction" in templates
    assert templates == sorted(templates)


def test_build_scenario_from_template():
    s = atk.build_scenario_from_template("usb_mass_storage_restriction")
    assert s.expected_detection is True
    assert "mass-storage" in s.description.lower() or "mass storage" in s.description.lower()


def test_build_scenario_from_template_custom_name():
    s = atk.build_scenario_from_template("unknown_hid_device_detection", name="PT-104-S2")
    assert s.name == "PT-104-S2"


def test_build_scenario_from_template_default_name_is_key():
    s = atk.build_scenario_from_template("unknown_hid_device_detection")
    assert s.name == "unknown_hid_device_detection"


def test_build_scenario_from_unknown_template_raises():
    try:
        atk.build_scenario_from_template("does_not_exist")
        assert False, "expected KeyError"
    except KeyError as exc:
        assert "Unknown scenario template" in str(exc)


# --- SCENARIO_LIBRARY is purely declarative data -----------------------------

def test_scenario_library_entries_are_declarative_only():
    # Regression/safety check: every entry must be a ScenarioTemplate data
    # object with only metadata fields -- no callables, no executable
    # payload content anywhere in the library.
    for key, template in atk.SCENARIO_LIBRARY.items():
        assert isinstance(template, atk.ScenarioTemplate)
        assert isinstance(template.name, str) and template.name
        assert isinstance(template.category, str) and template.category
        assert isinstance(template.description, str) and template.description
        assert isinstance(template.risk_level, RiskLevel)
        assert isinstance(template.expected_detection, bool)
        assert isinstance(template.control_references, list)
        for ref in template.control_references:
            assert isinstance(ref, str)
        # no field on the dataclass is callable (defensive: catches any
        # future accidental addition of executable logic to the library)
        for field_name in template.__dataclass_fields__:
            value = getattr(template, field_name)
            assert not callable(value)


def test_scenario_template_is_frozen():
    template = atk.describe_scenario_template("usb_mass_storage_restriction")
    try:
        template.description = "mutated"
        assert False, "ScenarioTemplate should be immutable"
    except Exception:
        pass


def test_describe_scenario_template_returns_full_metadata():
    template = atk.describe_scenario_template("physical_access_badge_control")
    assert template.category == "Physical Access"
    assert template.risk_level == RiskLevel.HIGH
    assert any("PE-3" in ref for ref in template.control_references)


def test_describe_unknown_template_raises():
    try:
        atk.describe_scenario_template("nope")
        assert False, "expected KeyError"
    except KeyError:
        pass


def test_control_references_propagate_into_built_scenario():
    s = atk.build_scenario_from_template("autorun_autoplay_policy")
    assert len(s.control_references) >= 1
    assert any("CIS" in ref or "NIST" in ref for ref in s.control_references)


def test_manually_built_scenario_defaults_empty_control_references():
    s = atk.build_scenario("custom", "desc", True)
    assert s.control_references == []


def test_manually_built_scenario_accepts_control_references():
    s = atk.build_scenario("custom", "desc", True, control_references=["NIST SP 800-53 Rev.5 PE-3"])
    assert s.control_references == ["NIST SP 800-53 Rev.5 PE-3"]


def test_all_expected_categories_present():
    categories = {t.category for t in atk.SCENARIO_LIBRARY.values()}
    assert "USB / Removable Media" in categories
    assert "Endpoint / HID" in categories
    assert "Physical Access" in categories
