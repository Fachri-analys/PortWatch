import json

from portwatch import hid_assessment
from portwatch.models import RiskLevel, USBDevice


def _device(vid="046D", pid="C52B", name="Logitech Keyboard", mfg="Logitech", is_hid=True,
            allow=None, instance="X", driver_service=None):
    return USBDevice(
        device_id=f"USB\\VID_{vid}&PID_{pid}\\{instance}",
        vendor_id=vid, product_id=pid, friendly_name=name, manufacturer=mfg,
        serial_number=instance, has_stable_serial=True, driver_service=driver_service,
        device_class=f"VID_{vid}&PID_{pid}",
        first_connected=None, last_connected=None, is_hid=is_hid, allowlist_match=allow,
    )


def test_no_hid_devices_returns_empty():
    findings = hid_assessment.assess_hid_devices([_device(is_hid=False)])
    assert findings == []


def test_multiple_interfaces_flagged():
    devices = [_device(), _device()]
    findings = hid_assessment.assess_hid_devices(devices)
    assert any("Multiple HID interfaces" in f.title for f in findings)


def test_multiple_interfaces_is_low_risk():
    # FP tuning: this signal alone is extremely common on legitimate
    # keyboards/mice with extra buttons -- must stay Low, not Medium/High.
    devices = [_device(), _device()]
    findings = hid_assessment.assess_hid_devices(devices)
    finding = next(f for f in findings if "Multiple HID interfaces" in f.title)
    assert finding.risk_level == RiskLevel.LOW


def test_allowlisted_group_not_flagged():
    devices = [_device(allow=True), _device(allow=True)]
    findings = hid_assessment.assess_hid_devices(devices)
    assert not any("Multiple HID interfaces" in f.title for f in findings)


def test_generic_name_flagged():
    devices = [_device(name="HID-compliant device", mfg=None)]
    findings = hid_assessment.assess_hid_devices(devices)
    assert any("generic identification" in f.title for f in findings)


def test_named_device_not_flagged_for_generic():
    devices = [_device(name="Logitech MX Keys", mfg="Logitech")]
    findings = hid_assessment.assess_hid_devices(devices)
    assert not any("generic identification" in f.title for f in findings)


# --- Composite HID + sibling interface: the main false-positive tuning target --

def test_composite_with_confirmed_mass_storage_flagged_high():
    hid = _device(vid="0951", pid="1666", is_hid=True, instance="MI_00", driver_service="HidUsb")
    storage = _device(vid="0951", pid="1666", is_hid=False, instance="MI_01", driver_service="USBSTOR")
    findings = hid_assessment.assess_hid_devices([hid, storage])
    match = next((f for f in findings if "confirmed mass-storage" in f.title), None)
    assert match is not None
    assert match.risk_level == RiskLevel.HIGH


def test_composite_with_confirmed_benign_driver_not_flagged_at_all():
    # Regression (the core FP bug): a webcam's audio/video sibling interface
    # must NOT be labeled a mass-storage/BadUSB pattern just because it
    # isn't HID. With a confirmed non-storage driver service, there must be
    # NO composite-related finding whatsoever.
    hid = _device(vid="046D", pid="082D", is_hid=True, instance="MI_02", driver_service="HidUsb")
    video = _device(vid="046D", pid="082D", is_hid=False, instance="MI_00", driver_service="usbvideo")
    findings = hid_assessment.assess_hid_devices([hid, video])
    assert not any("mass-storage" in f.title.lower() or "sibling interface type unconfirmed" in f.title for f in findings)


def test_composite_with_undetermined_driver_is_low_not_high():
    hid = _device(vid="9999", pid="0001", is_hid=True, instance="MI_00", driver_service=None)
    unknown_sibling = _device(vid="9999", pid="0001", is_hid=False, instance="MI_01", driver_service=None)
    findings = hid_assessment.assess_hid_devices([hid, unknown_sibling])
    match = next((f for f in findings if "sibling interface type unconfirmed" in f.title), None)
    assert match is not None
    assert match.risk_level == RiskLevel.LOW
    assert match.confidence.value.startswith("Possible")


def test_composite_allowlisted_not_flagged():
    hid = _device(vid="0951", pid="1666", is_hid=True, allow=True, driver_service="HidUsb")
    storage = _device(vid="0951", pid="1666", is_hid=False, allow=True, driver_service="USBSTOR")
    findings = hid_assessment.assess_hid_devices([hid, storage])
    assert not any("mass-storage" in f.title.lower() for f in findings)


def test_non_composite_hid_only_device_no_composite_finding():
    device = _device(is_hid=True)
    findings = hid_assessment.assess_hid_devices([device])
    assert not any("Composite HID" in f.title or "mass-storage" in f.title.lower() for f in findings)


# --- Known programmable hardware: weak single-signal evidence --------------

def test_known_programmable_hardware_flagged():
    device = _device(vid="2341", pid="8036", name="Arduino Leonardo")
    findings = hid_assessment.assess_hid_devices([device])
    assert any("programmable HID hardware" in f.title for f in findings)


def test_known_programmable_hardware_is_low_risk():
    # FP tuning: standalone VID/PID match against shared/unlicensed IDs
    # (many maker boards use voti.nl's shared 16C0 vendor ID) is weak
    # evidence on its own -- must be Low, not Medium/High.
    device = _device(vid="2341", pid="8036", name="Arduino Leonardo")
    findings = hid_assessment.assess_hid_devices([device])
    match = next(f for f in findings if "programmable HID hardware" in f.title)
    assert match.risk_level == RiskLevel.LOW


def test_unknown_vid_pid_not_flagged_as_programmable():
    device = _device(vid="046D", pid="C52B")
    findings = hid_assessment.assess_hid_devices([device])
    assert not any("programmable HID hardware" in f.title for f in findings)


# --- Missing serial ----------------------------------------------------------

def test_missing_serial_flagged():
    device = _device(instance="7&326c0ca&0&1")
    device.has_stable_serial = False
    findings = hid_assessment.assess_hid_devices([device])
    assert any("no usable serial number" in f.title for f in findings)


def test_device_with_raw_generated_id_but_stable_serial_true_not_flagged():
    # Regression: has_stable_serial is the authority now, not a bare
    # truthiness check on serial_number (which is always populated and can
    # no longer be used to detect "missing" on its own).
    device = _device()
    device.serial_number = "some-raw-value"
    device.has_stable_serial = True
    findings = hid_assessment.assess_hid_devices([device])
    assert not any("no usable serial number" in f.title for f in findings)


def test_missing_serial_suppressed_when_allowlisted():
    device = _device(allow=True, instance="7&326c0ca&0&1")
    device.has_stable_serial = False
    findings = hid_assessment.assess_hid_devices([device])
    assert not any("no usable serial number" in f.title for f in findings)


def test_duplicate_vid_pid_distinct_instances_both_assessed():
    # Regression: two distinct device records sharing VID/PID but different
    # instance IDs (duplicate identity scenario) must both still be
    # evaluated by the composite/missing-serial checks -- neither silently
    # dropped due to key collisions elsewhere in the pipeline.
    d1 = _device(instance="7&aaa&0&1")
    d1.has_stable_serial = False
    d2 = _device(instance="7&bbb&0&2")
    d2.has_stable_serial = False
    findings = hid_assessment.assess_hid_devices([d1, d2])
    missing_serial_findings = [f for f in findings if "no usable serial number" in f.title]
    assert len(missing_serial_findings) == 2
    affected = {f.affected_object for f in missing_serial_findings}
    assert d1.device_id in affected
    assert d2.device_id in affected


def test_custom_programmable_hardware_list_flags_device(tmp_path):
    device = _device(vid="DEAD", pid="BEEF", name="Custom Dev Board")
    findings = hid_assessment.assess_hid_devices(
        [device], custom_programmable_hardware={("DEAD", "BEEF"): "Internal Red Team Board"}
    )
    assert any("Internal Red Team Board" in f.title for f in findings)


def test_load_custom_list_from_valid_file(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"DEAD:BEEF": "Internal Red Team Board"}))
    result = hid_assessment.load_custom_programmable_hardware_list(path)
    assert result[("DEAD", "BEEF")] == "Internal Red Team Board"


def test_load_custom_list_missing_file_returns_empty(tmp_path):
    result = hid_assessment.load_custom_programmable_hardware_list(tmp_path / "nope.json")
    assert result == {}


def test_load_custom_list_malformed_json_returns_empty(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not valid json")
    result = hid_assessment.load_custom_programmable_hardware_list(path)
    assert result == {}


# --- End-to-end false-positive scenario: a realistic benign device set -----

def test_realistic_benign_device_set_produces_no_high_risk_findings():
    """A set of entirely ordinary, legitimate devices (a named keyboard with
    two HID interfaces for media keys, and a webcam with HID button +
    confirmed video driver) must not produce any High-risk finding. This is
    the toolkit's overall false-positive-rate guardrail: ordinary hardware
    should read as low-noise, not alarming."""
    keyboard_main = _device(vid="046D", pid="C31C", name="Logitech K380 Keyboard",
                             mfg="Logitech", instance="MI_00", driver_service="kbdhid")
    keyboard_media = _device(vid="046D", pid="C31C", name="Logitech K380 Keyboard",
                              mfg="Logitech", instance="MI_01", driver_service="HidUsb")
    webcam_video = _device(vid="046D", pid="082D", name="Logitech HD Webcam", mfg="Logitech",
                            is_hid=False, instance="MI_00", driver_service="usbvideo")
    webcam_hid = _device(vid="046D", pid="082D", name="Logitech HD Webcam Control", mfg="Logitech",
                          is_hid=True, instance="MI_02", driver_service="HidUsb")

    findings = hid_assessment.assess_hid_devices([keyboard_main, keyboard_media, webcam_video, webcam_hid])
    assert not any(f.risk_level == RiskLevel.HIGH for f in findings)
    # whatever low-noise findings remain (e.g. multiple-interfaces) must stay Low
    assert all(f.risk_level in (RiskLevel.LOW, RiskLevel.INFO) for f in findings)
