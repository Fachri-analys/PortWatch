from portwatch import baseline
from portwatch.models import AssessmentSession, ControlCheckResult, RiskLevel, USBDevice


def _device(device_id, vid, pid, serial, name, has_stable_serial=True):
    return USBDevice(
        device_id=device_id, vendor_id=vid, product_id=pid,
        friendly_name=name, manufacturer="Mfg", serial_number=serial,
        has_stable_serial=has_stable_serial, device_class="x",
        first_connected=None, last_connected=None,
    )


def _control(name, compliant, observed="state"):
    return ControlCheckResult(
        control_name=name, category="cat", expected_state="exp", observed_state=observed,
        compliant=compliant, risk_level=RiskLevel.INFO,
    )


def test_save_and_load_snapshot(tmp_path):
    session = AssessmentSession()
    session.devices = [_device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse")]
    path = baseline.save_snapshot(session, tmp_path / "baseline.json")
    loaded = baseline.load_snapshot(path)
    assert "USB\\VID_046D&PID_C52B\\S1" in loaded["devices"]


def test_new_device_flagged_as_added(tmp_path):
    base_session = AssessmentSession()
    base_session.devices = [_device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse")]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.devices = [
        _device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse"),
        _device("USB\\VID_0951&PID_1666\\S2", "0951", "1666", "S2", "USB Drive"),
    ]
    drift = baseline.compare_to_baseline(new_session, snap)
    added = [d for d in drift if d.change_type == "added"]
    assert len(added) == 1
    assert added[0].identifier == "USB\\VID_0951&PID_1666\\S2"


def test_removed_device_flagged(tmp_path):
    base_session = AssessmentSession()
    base_session.devices = [
        _device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse"),
        _device("USB\\VID_0951&PID_1666\\S2", "0951", "1666", "S2", "USB Drive"),
    ]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.devices = [_device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse")]
    drift = baseline.compare_to_baseline(new_session, snap)
    removed = [d for d in drift if d.change_type == "removed"]
    assert len(removed) == 1


def test_control_compliance_change_flagged():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", True, "1")]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", False, "0")]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert len(drift) == 1
    assert drift[0].category == "control"
    assert drift[0].change_type == "changed"
    assert drift[0].risk_level == RiskLevel.HIGH


def test_no_drift_when_unchanged():
    session = AssessmentSession()
    session.devices = [_device("USB\\VID_046D&PID_C52B\\S1", "046D", "C52B", "S1", "Mouse")]
    session.control_checks = [_control("UAC", True)]
    snap = baseline.build_snapshot(session)
    drift = baseline.compare_to_baseline(session, snap)
    assert drift == []


# --- Regression: duplicate / missing-serial device identity -----------------

def test_devices_without_serial_do_not_overwrite_each_other():
    # Regression: the previous (vendor_id, product_id, serial_number) key
    # collapsed two distinct devices sharing VID/PID with no real serial
    # into one snapshot entry, silently discarding one. device_id (the full
    # Windows instance path) must keep them distinct.
    session = AssessmentSession()
    session.devices = [
        _device("USB\\VID_1234&PID_5678\\7&aaa&0&1", "1234", "5678", "7&aaa&0&1", "Device A", has_stable_serial=False),
        _device("USB\\VID_1234&PID_5678\\7&bbb&0&2", "1234", "5678", "7&bbb&0&2", "Device B", has_stable_serial=False),
    ]
    snap = baseline.build_snapshot(session)
    assert len(snap["devices"]) == 2
    assert "USB\\VID_1234&PID_5678\\7&aaa&0&1" in snap["devices"]
    assert "USB\\VID_1234&PID_5678\\7&bbb&0&2" in snap["devices"]


def test_duplicate_vid_pid_both_removed_detected_independently():
    base_session = AssessmentSession()
    base_session.devices = [
        _device("USB\\VID_1234&PID_5678\\7&aaa&0&1", "1234", "5678", "7&aaa&0&1", "Device A", has_stable_serial=False),
        _device("USB\\VID_1234&PID_5678\\7&bbb&0&2", "1234", "5678", "7&bbb&0&2", "Device B", has_stable_serial=False),
    ]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.devices = [
        _device("USB\\VID_1234&PID_5678\\7&aaa&0&1", "1234", "5678", "7&aaa&0&1", "Device A", has_stable_serial=False),
    ]
    drift = baseline.compare_to_baseline(new_session, snap)
    removed = [d for d in drift if d.change_type == "removed"]
    assert len(removed) == 1
    assert removed[0].identifier == "USB\\VID_1234&PID_5678\\7&bbb&0&2"


# --- Regression: Unknown control status must never look like confirmed drift

def test_unknown_to_known_is_status_unknown_not_changed():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", None, "Unknown -- access denied")]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", True, "1")]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert len(drift) == 1
    assert drift[0].change_type == "status_unknown"
    assert drift[0].risk_level == RiskLevel.INFO


def test_known_to_unknown_is_status_unknown_not_changed():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", False, "0")]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", None, "Unknown -- query failed")]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert len(drift) == 1
    assert drift[0].change_type == "status_unknown"
    # must NOT be reported with the "changed"/HIGH-risk compliance-drift framing
    assert "confirmed configuration change" in drift[0].detail.lower()


def test_both_unknown_no_spurious_drift():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", None)]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", None)]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert drift == []


# --- Regression: explicit old_value/new_value/observed_at/data_source -----

def test_drift_item_has_old_new_value_for_control_change():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", True, "1")]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", False, "0")]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert drift[0].old_value == "1"
    assert drift[0].new_value == "0"
    assert drift[0].observed_at
    assert "security_control_validation" in drift[0].data_source


def test_drift_item_has_status_for_added_device():
    from portwatch.models import DeviceStatus
    session = AssessmentSession()
    session.devices = [_device("USB\\X", "046D", "C52B", "S1", "Mouse")]
    session.devices[0].status = DeviceStatus.PRESENT.value
    snap = baseline.build_snapshot(AssessmentSession())  # empty baseline
    drift = baseline.compare_to_baseline(session, snap)
    added = next(d for d in drift if d.change_type == "added")
    assert added.new_value == DeviceStatus.PRESENT.value
    assert added.old_value == ""
    assert "usb_recon" in added.data_source


# --- Regression: NOT_APPLICABLE never conflated with a confirmed change ----

def test_not_applicable_vs_pass_is_status_unknown_not_changed():
    from portwatch.models import ControlCheckResult, ControlStatus, RiskLevel as RL
    base_session = AssessmentSession()
    base_session.control_checks = [
        ControlCheckResult("RDP NLA", "cat", "exp", "n/a", None, RL.INFO, status=ControlStatus.NOT_APPLICABLE)
    ]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [
        ControlCheckResult("RDP NLA", "cat", "exp", "1", True, RL.INFO, status=ControlStatus.PASS)
    ]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert len(drift) == 1
    assert drift[0].change_type == "status_unknown"
    assert "Not Applicable" not in drift[0].detail or "NOT_APPLICABLE" in drift[0].detail


def test_not_applicable_both_sides_no_drift():
    from portwatch.models import ControlCheckResult, ControlStatus, RiskLevel as RL
    base_session = AssessmentSession()
    base_session.control_checks = [
        ControlCheckResult("RDP NLA", "cat", "exp", "n/a", None, RL.INFO, status=ControlStatus.NOT_APPLICABLE)
    ]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [
        ControlCheckResult("RDP NLA", "cat", "exp", "n/a", None, RL.INFO, status=ControlStatus.NOT_APPLICABLE)
    ]
    drift = baseline.compare_to_baseline(new_session, snap)
    assert drift == []


def test_old_snapshot_without_status_field_backfilled_from_compliant():
    # Regression: a snapshot saved before `status` existed (compliant only)
    # must still compare correctly via the compliant->status backfill.
    old_style_baseline = {
        "devices": {},
        "controls": {"UAC": {"compliant": True, "observed_state": "1"}},  # no "status" key
    }
    new_session = AssessmentSession()
    new_session.control_checks = [_control("UAC", False, "0")]
    drift = baseline.compare_to_baseline(new_session, old_style_baseline)
    assert len(drift) == 1
    assert drift[0].change_type == "changed"


def test_control_added_and_removed_detected():
    base_session = AssessmentSession()
    base_session.control_checks = [_control("UAC", True)]
    snap = baseline.build_snapshot(base_session)

    new_session = AssessmentSession()
    new_session.control_checks = [_control("SMBv1", False)]
    drift = baseline.compare_to_baseline(new_session, snap)
    change_types = {d.change_type for d in drift}
    assert "control_added" in change_types
    assert "control_removed" in change_types
