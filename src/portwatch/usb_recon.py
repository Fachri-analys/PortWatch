"""USB / HID Reconnaissance.

Purpose
-------
Enumerate USB and HID devices that are currently connected or have
historically been connected to the system, extracting metadata useful for
a penetration tester's device-posture review: VID/PID, friendly name,
serial number, device class, and first/last connection timestamps recovered
from the registry.

Prerequisites
-------------
Windows 10/11. Standard user can read most of HKLM\\SYSTEM\\...\\Enum;
some historical detail (first-install timestamps) benefits from admin
rights but the module degrades gracefully without them.

Input
-----
Optional allowlist (list of VID:PID strings) supplied by the operator.

Process
-------
Read-only enumeration of:
  - HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB
  - HKLM\\SYSTEM\\CurrentControlSet\\Enum\\HID
Cross-reference each device's VID/PID against the operator-supplied
allowlist, if any.

Output
------
List[USBDevice]. No device is labeled malicious -- VID/PID matching an
allowlist only flags policy deviation, never intent.

Status determination
---------------------
A registry subkey under Enum\\USB or Enum\\HID exists for every device the
system has EVER seen, connected or not -- its mere presence is NOT a signal
of whether the device is currently plugged in. Live presence is determined
via the Plug-and-Play Configuration Manager (CM_Locate_DevNodeW from
cfgmgr32.dll, accessed through ctypes -- no extra dependency required):
if the device's full instance ID resolves to a live devnode, status is
Present; if the registry entry exists but no live devnode is found, status
is Historical; if the determination itself cannot be made (non-Windows,
API call failed), status is Unknown -- never silently assumed to be either
Present or Historical.

Error handling
--------------
Missing registry hive, access-denied on a subkey, or non-Windows platform
each produce a logged warning and an empty/partial result -- never a crash.
"""
from __future__ import annotations

import re
import json
import os
import subprocess
import sys
from pathlib import Path

from .usb_vendors import lookup_vendor_name
from datetime import datetime

from .logging_setup import get_logger
from .models import DeviceStatus, USBDevice

log = get_logger()

_VID_PID_RE = re.compile(r"VID_(?P<vid>[0-9A-Fa-f]{4}).*PID_(?P<pid>[0-9A-Fa-f]{4})")

USB_ENUM_PATH = r"SYSTEM\CurrentControlSet\Enum\USB"
HID_ENUM_PATH = r"SYSTEM\CurrentControlSet\Enum\HID"


def _parse_vid_pid(hardware_id: str) -> tuple[str | None, str | None]:
    match = _VID_PID_RE.search(hardware_id)
    if not match:
        return None, None
    return match.group("vid").upper(), match.group("pid").upper()


def _filetime_to_iso(filetime: int | None) -> str | None:
    if not filetime:
        return None
    try:
        from datetime import timezone
        # Windows FILETIME: 100-ns intervals since 1601-01-01
        epoch_diff = 11644473600
        seconds = filetime / 10_000_000 - epoch_diff
        if seconds <= 0:
            return None
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _key_last_write_iso(winreg_mod, key) -> str | None:
    """Recover Windows registry key LastWriteTime via QueryInfoKey as forensic timestamp."""
    try:
        _, _, last_write_ft = winreg_mod.QueryInfoKey(key)
        return _filetime_to_iso(last_write_ft)
    except (AttributeError, OSError, ValueError, TypeError):
        return None


def _enumerate_registry_branch(winreg_mod, root_path: str, enumerator: str, is_hid: bool) -> list[USBDevice]:
    devices: list[USBDevice] = []
    try:
        root_key = winreg_mod.OpenKey(winreg_mod.HKEY_LOCAL_MACHINE, root_path)
    except OSError as exc:
        log.warning("Cannot open %s: %s", root_path, exc)
        return devices

    with root_key:
        idx = 0
        while True:
            try:
                device_class = winreg_mod.EnumKey(root_key, idx)
            except OSError:
                break
            idx += 1
            try:
                class_key = winreg_mod.OpenKey(root_key, device_class)
            except OSError:
                continue
            with class_key:
                jdx = 0
                while True:
                    try:
                        instance_id = winreg_mod.EnumKey(class_key, jdx)
                    except OSError:
                        break
                    jdx += 1
                    try:
                        inst_key = winreg_mod.OpenKey(class_key, instance_id)
                    except OSError:
                        continue
                    with inst_key:
                        devices.append(
                            _build_device(winreg_mod, inst_key, enumerator, device_class, instance_id, is_hid)
                        )
    return devices


def _reg_value(winreg_mod, key, name, default=None):
    try:
        value, _ = winreg_mod.QueryValueEx(key, name)
        return value
    except OSError:
        return default


def _looks_like_stable_serial(instance_id: str) -> bool:
    """Windows assigns a device instance ID that is either the device's own
    reported hardware serial (no '&') or a generated placeholder containing
    '&'-separated locally-unique bytes when the device has no real serial
    (e.g. '7&326c0ca&0&1'). The latter is NOT a persistent hardware identity
    -- it can be reassigned across reconnects/ports -- so it must not be
    treated the same as a genuine serial for tracking/dedup purposes."""
    return bool(instance_id) and "&" not in instance_id


def _determine_live_status(full_instance_id: str) -> DeviceStatus:
    """Resolve live presence via the Plug-and-Play Configuration Manager
    rather than registry subkey existence alone (see module docstring).
    Always returns UNKNOWN rather than guessing when the API is unavailable
    or the call fails for any reason."""
    if sys.platform != "win32":
        return DeviceStatus.UNKNOWN
    try:
        import ctypes

        cfgmgr32 = ctypes.windll.cfgmgr32  # type: ignore[attr-defined]
        devinst = ctypes.c_ulong()
        # CM_LOCATE_DEVNODE_NORMAL (0): only resolves devices in the CURRENT
        # (live) configuration -- phantom/historical devnodes are excluded.
        CM_LOCATE_DEVNODE_NORMAL = 0
        CR_SUCCESS = 0
        result = cfgmgr32.CM_Locate_DevNodeW(
            ctypes.byref(devinst), ctypes.c_wchar_p(full_instance_id), CM_LOCATE_DEVNODE_NORMAL
        )
        return DeviceStatus.PRESENT if result == CR_SUCCESS else DeviceStatus.HISTORICAL
    except Exception as exc:  # pragma: no cover - exercised only on Windows
        log.debug("Live-status determination failed for %s: %s", full_instance_id, exc)
        return DeviceStatus.UNKNOWN


def _clean_registry_string(val) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    # Windows INF MUI strings are formatted as "@infname.inf,%strkey%;Human Readable Name"
    if ";" in s and s.startswith("@"):
        s = s.split(";", 1)[1].strip()
    return s if s else None


def _build_device(winreg_mod, inst_key, enumerator, device_class, instance_id, is_hid) -> USBDevice:
    friendly_raw = _reg_value(winreg_mod, inst_key, "FriendlyName") or _reg_value(
        winreg_mod, inst_key, "DeviceDesc"
    )
    friendly = _clean_registry_string(friendly_raw)
    mfg = _clean_registry_string(_reg_value(winreg_mod, inst_key, "Mfg"))
    service = _reg_value(winreg_mod, inst_key, "Service")
    vid, pid = _parse_vid_pid(device_class)
    first_install_ft = _reg_value(winreg_mod, inst_key, "InstallDate")  # not always FILETIME

    # Full Windows device instance ID, e.g. "USB\VID_046D&PID_C52B\5&326c0ca&0&1".
    # This is the globally-unique identity Windows itself uses (matches what
    # Device Manager / CM_Locate_DevNodeW expect) -- it is used as-is for the
    # live-status lookup below and as the device's unique key everywhere else
    # in PortWatch (see baseline.py), instead of composing an identity from
    # vendor/product/serial, which collides when serial is absent or shared.
    full_instance_id = f"{enumerator}\\{device_class}\\{instance_id}"
    has_stable_serial = _looks_like_stable_serial(instance_id)
    reg_path = f"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\{full_instance_id}"
    verify_cmd = f'reg query "{reg_path}" & powershell -NoProfile -Command "Get-PnpDevice -InstanceId \'{full_instance_id}\' | Format-List Status,FriendlyName,Manufacturer,Service"'
    key_mtime = _key_last_write_iso(winreg_mod, inst_key)

    return USBDevice(
        device_id=full_instance_id,
        vendor_id=vid,
        product_id=pid,
        friendly_name=friendly,
        manufacturer=mfg,
        # Always keep the raw instance_id -- never discard it to None, even
        # when it is a generated (non-hardware) ID; has_stable_serial tells
        # callers whether it can be trusted as a persistent identity.
        serial_number=instance_id,
        has_stable_serial=has_stable_serial,
        driver_service=str(service) if service else None,
        device_class=device_class,
        first_connected=_filetime_to_iso(first_install_ft) if isinstance(first_install_ft, int) else None,
        last_connected=key_mtime,
        is_hid=is_hid,
        status=_determine_live_status(full_instance_id).value,
        raw={"instance_id": instance_id, "enumerator": enumerator, "registry_last_write": key_mtime},
        registry_path=reg_path,
        verify_command=verify_cmd,
    )


def _generate_mock_devices() -> list[USBDevice]:
    """Used on non-Windows platforms or when registry access fails, so the
    rest of the application (risk logic, reporting) remains testable. Status
    is explicitly Unknown (not Present) -- mock data makes no live-presence
    claim, consistent with _determine_live_status() returning Unknown on
    non-Windows."""
    now = datetime.now().isoformat(timespec="seconds")
    return [
        USBDevice(
            device_id="USB\\VID_046D&PID_C52B\\MOCK0001",
            vendor_id="046D",
            product_id="C52B",
            friendly_name="Logitech USB Receiver (mock)",
            manufacturer="Logitech",
            serial_number="MOCK0001",
            has_stable_serial=True,
            driver_service="HidUsb",
            device_class="VID_046D&PID_C52B",
            first_connected=now,
            last_connected=now,
            is_hid=True,
            status=DeviceStatus.UNKNOWN.value + " (mock data, no live-status source available)",
        ),
        USBDevice(
            device_id="USB\\VID_0951&PID_1666\\MOCK0002",
            vendor_id="0951",
            product_id="1666",
            friendly_name="Kingston DataTraveler (mock)",
            manufacturer="Kingston",
            serial_number="MOCK0002",
            has_stable_serial=True,
            driver_service="USBSTOR",
            device_class="VID_0951&PID_1666",
            first_connected=now,
            last_connected=now,
            is_hid=False,
            status=DeviceStatus.UNKNOWN.value + " (mock data, no live-status source available)",
        ),
        # A device with a Windows-generated (non-hardware) instance suffix,
        # to exercise has_stable_serial=False and duplicate-identity paths
        # in tests without requiring a live Windows registry.
        USBDevice(
            device_id="USB\\VID_1234&PID_5678\\7&326c0ca&0&1",
            vendor_id="1234",
            product_id="5678",
            friendly_name="Generic Composite Device (mock)",
            manufacturer=None,
            serial_number="7&326c0ca&0&1",
            has_stable_serial=False,
            device_class="VID_1234&PID_5678",
            first_connected=now,
            last_connected=now,
            is_hid=True,
            status=DeviceStatus.UNKNOWN.value + " (mock data, no live-status source available)",
        ),
        # A legitimate composite device (webcam: video+audio+HID-button
        # interfaces under one VID/PID, no storage) -- exercises the
        # false-positive-prone "composite HID + non-HID" path with a
        # confirmed non-storage sibling, which must NOT be flagged as a
        # BadUSB-pattern finding.
        USBDevice(
            device_id="USB\\VID_046D&PID_082D\\MOCK0003",
            vendor_id="046D",
            product_id="082D",
            friendly_name="Logitech HD Webcam (mock)",
            manufacturer="Logitech",
            serial_number="MOCK0003",
            has_stable_serial=True,
            driver_service="usbvideo",
            device_class="VID_046D&PID_082D",
            first_connected=now,
            last_connected=now,
            is_hid=False,
            status=DeviceStatus.UNKNOWN.value + " (mock data, no live-status source available)",
        ),
        USBDevice(
            device_id="USB\\VID_046D&PID_082D\\MOCK0003&MI_02",
            vendor_id="046D",
            product_id="082D",
            friendly_name="Logitech HD Webcam HID Control (mock)",
            manufacturer="Logitech",
            serial_number="MOCK0003&MI_02",
            has_stable_serial=False,
            driver_service="HidUsb",
            device_class="VID_046D&PID_082D",
            first_connected=now,
            last_connected=now,
            is_hid=True,
            status=DeviceStatus.UNKNOWN.value + " (mock data, no live-status source available)",
        ),
    ]


def apply_allowlist(devices: list[USBDevice], allowlist: list[str] | None) -> list[USBDevice]:
    """Two entry formats are accepted, case-insensitive, so an operator can
    trust either a device MODEL or one specific physical device:

      - 'VID:PID'            -- trusts every device of that model (coarse;
                                 matches the original PortWatch behavior)
      - a full device_id      -- e.g. 'USB\\VID_046D&PID_C52B\\5&326c0ca&0&1'
        (contains a backslash) -- trusts only that one physical device
        instance, matched against USBDevice.device_id exactly. This finer-
        grained form is adapted from Beamgun's (github.com/JLospinoso/
        beamgun) whitelist.cfg approach, which keys on the full Windows
        DeviceID rather than VID/PID alone -- useful when two devices
        share a model but only one is actually issued/trusted.

    A device matches if EITHER form in the allowlist applies to it.
    Mutates and returns the same list for convenience."""
    if not allowlist:
        for d in devices:
            d.allowlist_match = None
        return devices

    vid_pid_entries: set[str] = set()
    device_id_entries: set[str] = set()
    for entry in allowlist:
        cleaned = entry.strip()
        if "\\" in cleaned:
            device_id_entries.add(cleaned.upper())
        else:
            vid_pid_entries.add(cleaned.upper())

    for d in devices:
        matched_by_device_id = d.device_id.upper() in device_id_entries
        matched_by_vid_pid = bool(d.vendor_id and d.product_id) and f"{d.vendor_id}:{d.product_id}".upper() in vid_pid_entries
        if matched_by_device_id or matched_by_vid_pid:
            d.allowlist_match = True
        elif d.vendor_id and d.product_id:
            d.allowlist_match = False
        else:
            d.allowlist_match = None
    return devices


def _enrich_vendor_names(devices: list[USBDevice]) -> list[USBDevice]:
    for d in devices:
        if not d.manufacturer or d.manufacturer.strip().lower() in ("unknown", "generic", "(standard system devices)"):
            resolved = lookup_vendor_name(d.vendor_id)
            if resolved:
                d.manufacturer = resolved
    return devices


def _enumerate_linux_usb_devices(sysfs_root: Path = Path("/sys/bus/usb/devices")) -> list[USBDevice]:
    """Read-only Linux USB enumeration via /sys/bus/usb/devices."""
    if not sysfs_root.exists():
        return []
    devices: list[USBDevice] = []
    for dev_dir in sorted(sysfs_root.iterdir()):
        vid_file = dev_dir / "idVendor"
        pid_file = dev_dir / "idProduct"
        if not vid_file.exists() or not pid_file.exists():
            continue
        try:
            vid = vid_file.read_text(encoding="utf-8", errors="ignore").strip().upper()
            pid = pid_file.read_text(encoding="utf-8", errors="ignore").strip().upper()
            if not vid or not pid:
                continue
            product = (dev_dir / "product").read_text(encoding="utf-8", errors="ignore").strip() if (dev_dir / "product").exists() else f"USB Device {vid}:{pid}"
            mfg = (dev_dir / "manufacturer").read_text(encoding="utf-8", errors="ignore").strip() if (dev_dir / "manufacturer").exists() else None
            serial = (dev_dir / "serial").read_text(encoding="utf-8", errors="ignore").strip() if (dev_dir / "serial").exists() else None
            bclass = (dev_dir / "bDeviceClass").read_text(encoding="utf-8", errors="ignore").strip().lower() if (dev_dir / "bDeviceClass").exists() else ""
            is_hid = bclass == "03" or "hid" in product.lower()
            devices.append(
                USBDevice(
                    device_id=f"USB\\VID_{vid}&PID_{pid}\\{serial or dev_dir.name}",
                    vendor_id=vid,
                    product_id=pid,
                    friendly_name=product,
                    manufacturer=mfg,
                    serial_number=serial,
                    has_stable_serial=bool(serial),
                    is_hid=is_hid,
                    status="OK",
                    raw={"source": str(dev_dir)},
                )
            )
        except OSError:
            continue
    return _enrich_vendor_names(devices)


def _enumerate_macos_usb_devices() -> list[USBDevice]:
    """Read-only macOS USB enumeration via `system_profiler SPUSBDataType -json`."""
    try:
        proc = subprocess.run(
            ["system_profiler", "SPUSBDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        payload = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []

    devices: list[USBDevice] = []

    def _walk(items: list[dict]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_vid = str(item.get("vendor_id") or "")
            raw_pid = str(item.get("product_id") or "")
            vid = raw_vid.replace("0x", "").split()[0].upper().zfill(4) if raw_vid else None
            pid = raw_pid.replace("0x", "").split()[0].upper().zfill(4) if raw_pid else None
            if vid and pid:
                name = str(item.get("_name") or f"USB Device {vid}:{pid}")
                mfg = item.get("manufacturer")
                serial = item.get("serial_num")
                devices.append(
                    USBDevice(
                        device_id=f"USB\\VID_{vid}&PID_{pid}\\{serial or name}",
                        vendor_id=vid,
                        product_id=pid,
                        friendly_name=name,
                        manufacturer=str(mfg) if mfg else None,
                        serial_number=str(serial) if serial else None,
                        has_stable_serial=bool(serial),
                        is_hid="keyboard" in name.lower() or "mouse" in name.lower() or "hid" in name.lower(),
                        status="OK",
                        raw={"source": "system_profiler SPUSBDataType"},
                    )
                )
            nested = item.get("_items")
            if isinstance(nested, list):
                _walk(nested)

    _walk(payload.get("SPUSBDataType", []))
    return _enrich_vendor_names(devices)


def enumerate_usb_devices(
    allowlist: list[str] | None = None,
    *,
    use_mock: bool = False,
    enrich_setupapi: bool = True,
) -> list[USBDevice]:
    """Main entry point. Returns combined USB + HID device list, read-only."""
    if use_mock:
        devices = _generate_mock_devices()
        return apply_allowlist(_enrich_vendor_names(devices), allowlist)

    if sys.platform.startswith("linux"):
        devices = _enumerate_linux_usb_devices()
        if devices:
            return apply_allowlist(devices, allowlist)
        log.warning("Linux sysfs USB enumeration returned no devices; falling back to mock data.")
        return apply_allowlist(_enrich_vendor_names(_generate_mock_devices()), allowlist)

    if sys.platform == "darwin":
        devices = _enumerate_macos_usb_devices()
        if devices:
            return apply_allowlist(devices, allowlist)
        log.warning("macOS system_profiler returned no USB devices; falling back to mock data.")
        return apply_allowlist(_enrich_vendor_names(_generate_mock_devices()), allowlist)

    if sys.platform != "win32":
        log.warning("Unsupported OS (%s): returning mock USB/HID data for testing.", sys.platform)
        return apply_allowlist(_enrich_vendor_names(_generate_mock_devices()), allowlist)

    try:
        import winreg  # type: ignore
    except ImportError:
        log.error("winreg unavailable; cannot enumerate USB devices on this system.")
        return []

    devices = _enumerate_registry_branch(winreg, USB_ENUM_PATH, "USB", is_hid=False)
    devices += _enumerate_registry_branch(winreg, HID_ENUM_PATH, "HID", is_hid=True)

    # Enrich historical first-install timestamps & driver INF paths from SetupAPI log
    if enrich_setupapi:
        try:
            from .setupapi_forensics import SetupapiForensicParser
            setup_entries = SetupapiForensicParser.parse_file()
            by_instance = {}
            for se in setup_entries:
                by_instance.setdefault(se.device_instance_id.upper(), se)
            for d in devices:
                entry = by_instance.get(d.device_id.upper())
                if entry:
                    if not d.first_connected and entry.install_start_time != "UNKNOWN":
                        d.first_connected = entry.install_start_time
                    d.raw["setupapi_inf"] = entry.driver_inf_path
                    d.raw["setupapi_status"] = entry.status
        except Exception as exc:
            log.debug("SetupAPI enrichment skipped: %s", exc)

    log.info("USB reconnaissance: %d device(s) enumerated.", len(devices))
    return apply_allowlist(_enrich_vendor_names(devices), allowlist)
