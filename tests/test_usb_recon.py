from portwatch import usb_recon
from portwatch.models import DeviceStatus


def test_mock_devices_generated():
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    assert len(devices) == 5
    assert any(d.is_hid for d in devices)
    assert any(not d.is_hid for d in devices)


def test_mock_devices_include_driver_service_for_fp_testing():
    # Regression: driver_service must be populated on mock data so
    # hid_assessment's false-positive-tuned composite check is exercisable
    # without a live Windows registry.
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    storage = next(d for d in devices if d.vendor_id == "0951")
    assert storage.driver_service == "USBSTOR"
    hid = next(d for d in devices if d.vendor_id == "046D" and d.product_id == "C52B")
    assert hid.driver_service == "HidUsb"
    webcam_video = next(d for d in devices if d.vendor_id == "046D" and d.product_id == "082D" and not d.is_hid)
    assert webcam_video.driver_service == "usbvideo"


def test_mock_devices_status_is_unknown_not_assumed_present():
    # Regression: mock data must never claim a live-presence status it
    # cannot actually back up -- status should start with "Unknown".
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    for d in devices:
        assert d.status.startswith(DeviceStatus.UNKNOWN.value)


def test_allowlist_match_true():
    devices = usb_recon.enumerate_usb_devices(allowlist=["046D:C52B"], use_mock=True)
    hid = next(d for d in devices if d.vendor_id == "046D" and d.product_id == "C52B")
    assert hid.allowlist_match is True


def test_allowlist_match_false_for_unlisted():
    devices = usb_recon.enumerate_usb_devices(allowlist=["FFFF:FFFF"], use_mock=True)
    assert all(d.allowlist_match is False for d in devices if d.vendor_id)


def test_allowlist_full_device_id_matches_single_physical_device():
    # Adapted from Beamgun's whitelist.cfg approach (full DeviceID, not
    # just VID:PID) -- trusts one specific physical device instance.
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    target = next(d for d in devices if d.vendor_id == "046D" and d.product_id == "C52B")
    usb_recon.apply_allowlist(devices, [target.device_id])
    assert target.allowlist_match is True
    # a different device sharing no VID/PID/device_id must not match
    other = next(d for d in devices if d.device_id != target.device_id and d.vendor_id)
    assert other.allowlist_match is False


def test_allowlist_device_id_does_not_trust_sibling_same_model():
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    webcam_devices = [d for d in devices if d.vendor_id == "046D" and d.product_id == "082D"]
    assert len(webcam_devices) >= 2
    target = webcam_devices[0]
    usb_recon.apply_allowlist(devices, [target.device_id])
    sibling = next(d for d in webcam_devices if d.device_id != target.device_id)
    assert target.allowlist_match is True
    assert sibling.allowlist_match is False  # same VID/PID, different device_id -- NOT trusted


def test_allowlist_mixed_vid_pid_and_device_id_entries():
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    storage = next(d for d in devices if d.vendor_id == "0951")
    webcam_video = next(d for d in devices if d.vendor_id == "046D" and d.product_id == "082D" and not d.is_hid)
    usb_recon.apply_allowlist(devices, [f"{storage.vendor_id}:{storage.product_id}", webcam_video.device_id])
    assert storage.allowlist_match is True
    assert webcam_video.allowlist_match is True


def test_no_allowlist_leaves_none():
    devices = usb_recon.enumerate_usb_devices(allowlist=None, use_mock=True)
    assert all(d.allowlist_match is None for d in devices)


def test_vid_pid_parsing():
    vid, pid = usb_recon._parse_vid_pid("VID_046D&PID_C52B")
    assert vid == "046D"
    assert pid == "C52B"


def test_vid_pid_parsing_no_match():
    vid, pid = usb_recon._parse_vid_pid("NOT_A_HARDWARE_ID")
    assert vid is None
    assert pid is None


def test_device_id_includes_enumerator_prefix():
    # Regression: device_id must be the FULL Windows device instance ID
    # ("USB\VID_xxxx&PID_yyyy\instance"), not just "class\instance" -- the
    # full form is required both for global uniqueness (baseline.py keys on
    # it) and to match what CM_Locate_DevNodeW expects.
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    for d in devices:
        assert d.device_id.startswith("USB\\") or d.device_id.startswith("HID\\")
        assert d.device_class in d.device_id


def test_stable_vs_generated_serial_distinguished():
    # Regression: a device with a Windows-generated (non-hardware) instance
    # suffix must be flagged has_stable_serial=False while STILL keeping the
    # raw ID in serial_number -- never discarded to None.
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    generated = next(d for d in devices if not d.has_stable_serial)
    assert generated.serial_number is not None
    assert "&" in generated.serial_number
    stable = next(d for d in devices if d.has_stable_serial)
    assert "&" not in stable.serial_number


def test_looks_like_stable_serial_heuristic():
    assert usb_recon._looks_like_stable_serial("ABC123XYZ") is True
    assert usb_recon._looks_like_stable_serial("7&326c0ca&0&1") is False
    assert usb_recon._looks_like_stable_serial("") is False


def test_determine_live_status_unknown_off_windows(monkeypatch):
    # Regression: on a platform without the PnP Configuration Manager
    # available, live status must be Unknown -- never guessed as Present
    # or Historical.
    monkeypatch.setattr(usb_recon.sys, "platform", "linux")
    status = usb_recon._determine_live_status("USB\\VID_046D&PID_C52B\\TEST")
    assert status == DeviceStatus.UNKNOWN


def test_duplicate_vendor_product_different_instances_both_kept():
    # Regression: two distinct physical devices sharing the same VID/PID
    # (duplicate model, or no real hardware serial) must both survive
    # enumeration -- never collapsed/overwritten because of shared
    # vendor/product identity.
    devices = usb_recon.enumerate_usb_devices(use_mock=True)
    by_vid_pid = {}
    for d in devices:
        by_vid_pid.setdefault((d.vendor_id, d.product_id), []).append(d)
    # every group's devices must have distinct device_id even if VID/PID match
    for group in by_vid_pid.values():
        ids = [d.device_id for d in group]
        assert len(ids) == len(set(ids))
