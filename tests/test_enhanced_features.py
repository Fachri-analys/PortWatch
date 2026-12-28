"""Unit tests for Advanced Precision & Real-Time Enhancements.

Covers:
  - HIDDescriptorAnalyzer: legitimate composite signatures (Logitech/Dell) vs TinyUSB/CDC anomalies
  - USBDeviceWatcher: background state monitoring, simulated arrival & removal callbacks
  - PortWatchService integration: descriptor structure analysis and continuous watcher lifecycle
"""
from __future__ import annotations

import time

import pytest

from portwatch.device_watcher import USBDeviceWatcher
from portwatch.hid_descriptor import (
    DescriptorProfileType,
    HIDDescriptorAnalyzer,
    HIDStructureAnalysis,
)
from portwatch.models import USBDevice
from portwatch.service import PortWatchService


def _create_device(**overrides) -> USBDevice:
    defaults = {
        "device_id": "USB\\VID_046D&PID_C52B\\TEST_DEV",
        "vendor_id": "046D",
        "product_id": "C52B",
        "friendly_name": "Logitech USB Receiver",
        "manufacturer": "Logitech",
        "serial_number": "SN123456",
        "is_hid": True,
        "has_stable_serial": True,
        "driver_service": "HidUsb",
    }
    defaults.update(overrides)
    return USBDevice(**defaults)


# ============================================================================
# Deep Descriptor Structure Tests
# ============================================================================

def test_legitimate_logitech_receiver_signature():
    dev = _create_device(vendor_id="046D", product_id="C52B")
    analysis = HIDDescriptorAnalyzer.analyze_device_structure(dev)
    assert isinstance(analysis, HIDStructureAnalysis)
    assert analysis.profile_type == DescriptorProfileType.MULTI_INTERFACE_GAMING
    assert analysis.is_anomaly_detected is False
    assert len(analysis.heuristic_notes) > 0


def test_tinyusb_cdc_hid_colocation_anomaly():
    bad_dev = _create_device(
        vendor_id="303A",
        product_id="1001",
        friendly_name="Generic Keyboard",
        driver_service="usbser",  # CDC Serial
    )
    analysis = HIDDescriptorAnalyzer.analyze_device_structure(bad_dev)
    assert analysis.is_anomaly_detected is True
    assert any(a.code == "CDC_HID_COLOCATION" for a in analysis.anomalies)
    assert analysis.profile_type == DescriptorProfileType.BOGUS_SPOOFED_PROFILE


def test_mass_storage_keyboard_binding_anomaly():
    bad_storage_hid = _create_device(
        vendor_id="16C0",
        product_id="0483",
        friendly_name="Teensy Keyboard Storage",
        driver_service="usbstor",  # Mass storage + HID
    )
    analysis = HIDDescriptorAnalyzer.analyze_device_structure(bad_storage_hid)
    assert analysis.is_anomaly_detected is True
    assert any(a.code == "MASS_STORAGE_KEYBOARD_BINDING" for a in analysis.anomalies)


# ============================================================================
# Real-Time Device Watcher Tests
# ============================================================================

def test_device_watcher_lifecycle():
    watcher = USBDeviceWatcher(poll_interval_sec=0.5, use_mock=True)
    assert not watcher.is_running()
    watcher.start()
    assert watcher.is_running()
    watcher.stop()
    assert not watcher.is_running()


def test_device_watcher_simulated_callbacks():
    arrivals: list[USBDevice] = []
    removals: list[USBDevice] = []

    watcher = USBDeviceWatcher(
        poll_interval_sec=0.5,
        use_mock=True,
        on_device_arrived=lambda d: arrivals.append(d),
        on_device_removed=lambda d: removals.append(d),
    )

    test_dev = _create_device(device_id="USB\\VID_9999&PID_8888\\TEST_WATCHER")
    watcher.simulate_event("arrived", test_dev)
    assert len(arrivals) == 1
    assert arrivals[0].device_id == test_dev.device_id

    watcher.simulate_event("removed", test_dev)
    assert len(removals) == 1
    assert removals[0].device_id == test_dev.device_id


# ============================================================================
# Service Layer Integration
# ============================================================================

def test_service_watcher_and_descriptor_integration():
    svc = PortWatchService(use_mock=True, engagement_name="Watcher Service Test")
    dev = _create_device(vendor_id="046D", product_id="C52B")

    # Descriptor structure analysis
    analysis = svc.analyze_hid_descriptor_structure(dev)
    assert analysis.is_anomaly_detected is False

    # Watcher lifecycle
    watcher = svc.start_device_watcher(poll_interval=0.5)
    assert watcher.is_running()
    svc.stop_device_watcher()
    assert svc.watcher is None
