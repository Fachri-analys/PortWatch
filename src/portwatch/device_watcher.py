"""Real-time USB Device Watcher & Arrival Monitor.

Provides continuous background monitoring of Windows USB device insertions/removals
using polling / PnP registry state change tracking, immediately invoking callback
listeners and streaming WebSocket events without requiring manual scans.
"""
from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .logging_setup import get_logger
from .models import USBDevice
from .usb_recon import enumerate_usb_devices

log = get_logger()


@dataclass
class DeviceChangeEvent:
    change_type: str  # "arrived" or "removed"
    device: USBDevice
    timestamp: float


class USBDeviceWatcher:
    """Thread-safe background observer monitoring USB PnP state changes."""

    def __init__(
        self,
        poll_interval_sec: float = 2.0,
        use_mock: bool = False,
        on_device_arrived: Optional[Callable[[USBDevice], None]] = None,
        on_device_removed: Optional[Callable[[USBDevice], None]] = None,
    ) -> None:
        self.poll_interval = poll_interval_sec
        self.use_mock = use_mock
        self.on_device_arrived = on_device_arrived
        self.on_device_removed = on_device_removed
        self._stop_event = threading.Event()
        self._known_devices: dict[str, USBDevice] = {}
        self._worker_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the background monitoring thread."""
        if self._worker_thread and self._worker_thread.is_alive():
            return
        self._stop_event.clear()
        # Initialize baseline state (lightweight poll without repeated SetupAPI log parsing)
        initial = enumerate_usb_devices(use_mock=self.use_mock, enrich_setupapi=False)
        self._known_devices = {d.device_id: d for d in initial}
        self._worker_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._worker_thread.start()
        log.info("USBDeviceWatcher: Started monitoring (poll interval: %.1fs)", self.poll_interval)

    def stop(self) -> None:
        """Stop background monitoring."""
        self._stop_event.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=1.0)
        log.info("USBDeviceWatcher: Stopped.")

    def is_running(self) -> bool:
        return self._worker_thread is not None and self._worker_thread.is_alive()

    def simulate_event(self, change_type: str, device: USBDevice) -> None:
        """Manually trigger an arrival/removal event (used for unit testing & CI)."""
        if change_type == "arrived":
            self._known_devices[device.device_id] = device
            if self.on_device_arrived:
                self.on_device_arrived(device)
        elif change_type == "removed":
            self._known_devices.pop(device.device_id, None)
            if self.on_device_removed:
                self.on_device_removed(device)

    def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                time.sleep(self.poll_interval)
                if self._stop_event.is_set():
                    break
                current_devices = enumerate_usb_devices(use_mock=self.use_mock, enrich_setupapi=False)
                current_map = {d.device_id: d for d in current_devices}

                # Detect newly plugged-in active devices (arrivals)
                for dev_id, dev in current_map.items():
                    if dev_id not in self._known_devices:
                        st_up = (dev.status or "").strip().upper()
                        if not self.use_mock and st_up and not (st_up == "OK" or st_up.startswith("PRESENT")):
                            continue
                        log.info("USBDeviceWatcher: Device ARRIVED -> %s (VID:%s PID:%s)", dev.friendly_name, dev.vendor_id, dev.product_id)
                        if self.on_device_arrived:
                            try:
                                self.on_device_arrived(dev)
                            except Exception as exc:
                                log.warning("Error in on_device_arrived callback: %s", exc)

                # Detect disconnected devices (removals)
                for dev_id, dev in list(self._known_devices.items()):
                    if dev_id not in current_map:
                        log.info("USBDeviceWatcher: Device REMOVED -> %s", dev.friendly_name)
                        if self.on_device_removed:
                            try:
                                self.on_device_removed(dev)
                            except Exception as exc:
                                log.warning("Error in on_device_removed callback: %s", exc)

                self._known_devices = current_map
            except Exception as exc:
                log.warning("USBDeviceWatcher error in loop: %s", exc)
