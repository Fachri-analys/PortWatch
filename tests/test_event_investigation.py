from portwatch import event_investigation as ei


def test_mock_events_returned_with_use_mock_true():
    result = ei.query_events("System", use_mock=True)
    assert result.accessible is True
    assert result.error is None
    assert len(result.events) >= 1
    assert all(e.log_name == "System" for e in result.events)


def test_event_id_filter_applied_to_mock():
    result = ei.query_events("System", event_ids={20001}, use_mock=True)
    assert all(e.event_id == 20001 for e in result.events)


def test_build_timeline_sorts_newest_first():
    result = ei.query_events("System", use_mock=True)
    timeline = ei.build_timeline(result.events)
    times = [e.time_created for e in timeline]
    assert times == sorted(times, reverse=True)


# --- Regression: access failure must be distinguishable from empty results --

def test_non_windows_fallback_without_explicit_mock_is_not_accessible(monkeypatch):
    # use_mock=False on a non-Windows platform returns mock data as a
    # fallback, but that is NOT a successful real query -- accessible must
    # be False with an explanatory error, never silently "accessible=True,
    # 0 events."
    monkeypatch.setattr(ei.sys, "platform", "linux")
    result = ei.query_events("System", use_mock=False)
    assert result.accessible is False
    assert result.error is not None
    assert "non-windows" in result.error.lower()


def test_explicit_mock_request_is_accessible_true():
    # An operator who explicitly asked for mock data gets a "successful"
    # mock query -- this is different from the implicit non-Windows
    # fallback above.
    result = ei.query_events("System", use_mock=True)
    assert result.accessible is True


def test_event_query_result_events_default_empty_list():
    from portwatch.models import EventQueryResult
    result = EventQueryResult()
    assert result.events == []
    assert result.accessible is True
    assert result.error is None


def test_is_usb_related_event_filters_virtual_pnp_noise():
    from portwatch.models import EventRecord
    usb_ev = EventRecord(410, "Microsoft-Windows-Kernel-PnP/Configuration", "Kernel-PnP", "Information",
                         "2026-11-30T00:00:00Z", "DeviceInstanceId=USB\\VID_046D&PID_C52B\\1234; DriverName=hidusb.inf")
    hid_ev = EventRecord(420, "Microsoft-Windows-Kernel-PnP/Configuration", "Kernel-PnP", "Information",
                         "2026-11-30T00:00:00Z", "DeviceInstanceId=HID\\VID_04F3&PID_22B2\\6&123")
    wintun_ev = EventRecord(420, "Microsoft-Windows-Kernel-PnP/Configuration", "Kernel-PnP", "Information",
                            "2026-11-30T00:00:00Z", "DeviceInstanceId=SWD\\WINTUN\\{9BEB3451}; DriverName=oem25.inf")
    vms_ev = EventRecord(410, "Microsoft-Windows-Kernel-PnP/Configuration", "Kernel-PnP", "Information",
                         "2026-11-30T00:00:00Z", "DeviceInstanceId=ROOT\\VMS_MP\\0000")
    assert ei.is_usb_related_event(usb_ev) is True
    assert ei.is_usb_related_event(hid_ev) is True
    assert ei.is_usb_related_event(wintun_ev) is False
    assert ei.is_usb_related_event(vms_ev) is False
