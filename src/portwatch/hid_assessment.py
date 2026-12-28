"""HID Assessment.

Purpose
-------
Evaluate connected HID (Human Interface Device) entries for characteristics
that *correlate* with elevated risk in physical/USB-based attack scenarios
(e.g. BadUSB-style keystroke injection, rogue keyboards presenting as mice).
This module never declares a device malicious; it produces *indicator*
findings with explicit confidence levels so an analyst makes the final call.

Prerequisites
-------------
A list[USBDevice] from usb_recon (is_hid=True entries are relevant).

Input
-----
USBDevice list, optional allowlist result already applied.

Process
-------
Heuristic checks, each independently toggleable and each contributing at
most a Possible/Likely confidence finding, never Confirmed from VID/PID
alone:
  - Multiple HID interfaces under a single VID/PID not on allowlist
  - Generic/missing friendly name combined with HID class (common in
    cheap re-flashed HID implants, but also common in legitimate generic
    devices -- hence Possible, not Confirmed)
  - Composite HID + a sibling interface CONFIRMED (via the Windows driver
    Service name, e.g. "USBSTOR") to be mass storage -- the classic
    BadUSB/Rubber-Ducky-with-payload-partition pattern

False-positive tuning
-----------------------
Composite devices are extremely common and legitimate (webcams expose
video+audio+HID-button interfaces; many keyboards expose 2+ HID
interfaces for media keys). Earlier versions of this check flagged ANY
HID device sharing a VID/PID with ANY non-HID interface as a likely
BadUSB pattern regardless of what that other interface actually was --
labeling a webcam's audio interface "mass storage" was a false positive
by construction. This version only escalates to High/Likely when the
sibling interface's Windows driver Service name (usb_recon.py now
captures this from the registry) is a known mass-storage driver
(USBSTOR/disk/cdrom). A composite device whose sibling driver is known-
benign (video/audio/print/etc.) produces NO finding at all. A composite
device whose sibling driver could not be determined produces only a Low-
risk/Possible-confidence note, not a Likely/High one, since the pattern is
genuinely unconfirmed. Risk levels for the weaker standalone heuristics
(multiple HID interfaces, known-programmable-hardware VID/PID) were also
lowered from Medium to Low, reflecting that each is, on its own, weak
single-signal evidence common in legitimate hardware.

Output
------
list[Finding]

Error handling
--------------
Empty device list -> empty findings, no error.
"""
from __future__ import annotations

import json
from pathlib import Path

from .fingerprint import AUTHORIZED_VENDORS, DeviceFingerprinter
from .logging_setup import get_logger
from .models import ConfidenceLevel, Finding, FindingType, RiskLevel, USBDevice, merge_findings

# Every Finding this module produces is a heuristic indicator, never a
# confirmed/exploited vulnerability -- see FindingType.INDICATOR's docstring
# in models.py. Applied consistently to every Finding() call below.
_INDICATOR_DATA_SOURCE = "Windows Registry: HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB,HID (via usb_recon)"

log = get_logger()

GENERIC_NAME_TOKENS = {"usb input device", "hid-compliant device", "generic", "unknown device"}

# Windows driver Service names (registry "Service" value) that confirm an
# interface is mass storage -- this is the authoritative signal used to
# decide whether a composite HID device's sibling interface is actually the
# BadUSB-pattern "mass storage" rather than something benign (video, audio,
# print, card reader) that merely isn't HID either.
MASS_STORAGE_DRIVER_SERVICES = {"usbstor", "disk", "cdrom", "sffdisk", "sffp_mmc"}

# Driver services that are common, benign, non-storage composite siblings.
# Not used to suppress anything by name (absence from this set already
# means "not confirmed storage" and is handled as such); kept here only for
# documentation of what we expect to see and intentionally do NOT flag.
KNOWN_BENIGN_NON_STORAGE_DRIVER_SERVICES = {"usbvideo", "usbaudio", "usbprint", "winusb", "usbccgp"}

# VID/PID pairs commonly shipped on programmable microcontroller/development
# boards (Arduino Leonardo/Micro, Teensy, Digispark, Raspberry Pi Pico in HID
# mode, etc.) that are frequently reused in BadUSB-style keystroke-injection
# hardware. These boards are also legitimately used by developers/makers, so
# a match is reported as a Possible-confidence indicator only -- never as a
# verdict -- and is suppressed entirely for allowlisted devices.
KNOWN_PROGRAMMABLE_HID_VID_PID = {
    ("2341", "8036"): "Arduino Leonardo",
    ("2341", "8037"): "Arduino Micro",
    ("16C0", "0483"): "Teensyduino (Teensy)",
    ("16C0", "0478"): "Digispark (micronucleus bootloader family)",
    ("1B4F", "9206"): "SparkFun Pro Micro",
    ("2E8A", "000A"): "Raspberry Pi Pico (HID mode)",
}


def _is_generic_name(name: str | None) -> bool:
    if not name:
        return True
    return name.strip().lower() in GENERIC_NAME_TOKENS


def load_custom_programmable_hardware_list(path: Path) -> dict[tuple[str, str], str]:
    """Loads an operator-maintained supplement to KNOWN_PROGRAMMABLE_HID_VID_PID
    from a JSON file: {"VID:PID": "Board name", ...}. Lets an operator extend
    the reference list for a specific engagement without editing source code.

    Error handling: a missing or malformed file logs a warning and returns an
    empty dict -- the built-in list still applies, nothing crashes."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("Could not load custom programmable-hardware list from %s: %s", path, exc)
        return {}
    result: dict[tuple[str, str], str] = {}
    for key, name in raw.items():
        try:
            vid, pid = key.split(":")
            result[(vid.upper(), pid.upper())] = name
        except ValueError:
            log.warning("Skipping malformed VID:PID key in %s: %r", path, key)
    return result


def assess_hid_devices(
    devices: list[USBDevice],
    *,
    custom_programmable_hardware: dict[tuple[str, str], str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    hid_devices = [d for d in devices if d.is_hid]

    if not hid_devices:
        log.info("HID assessment: no HID devices present in input set.")
        return findings

    vid_pid_groups: dict[tuple[str | None, str | None], list[USBDevice]] = {}
    for d in hid_devices:
        vid_pid_groups.setdefault((d.vendor_id, d.product_id), []).append(d)

    for (vid, pid), group in vid_pid_groups.items():
        if not vid or not pid:
            continue
        if len(group) > 1 and not any(d.allowlist_match for d in group):
            if (vid.upper() in AUTHORIZED_VENDORS) and all("&COL" in d.device_id.upper() for d in group):
                continue
            verify_cmd = f'powershell -NoProfile -Command "Get-PnpDevice | Where-Object {{ $_.InstanceId -match \'VID_{vid}&PID_{pid}\' }} | Format-Table Status,Class,FriendlyName,InstanceId -AutoSize"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title=f"Multiple HID interfaces under VID_{vid}&PID_{pid}",
                    description=(
                        f"{len(group)} HID interface(s) share the same VID/PID and are not on "
                        "the configured allowlist. Composite HID devices presenting several "
                        "interfaces are a known (not exclusive) pattern for keystroke-injection "
                        "hardware; this is ALSO extremely common on legitimate keyboards/mice "
                        "(media keys, extra buttons), so this alone is weak, low-severity evidence."
                    ),
                    risk_level=RiskLevel.LOW,
                    confidence=ConfidenceLevel.POSSIBLE,
                    evidence=[d.device_id for d in group],
                    recommendation=(
                        "Verifikasi fisik perangkat pada port USB. Jika sah, tambahkan VID:PID ke allowlist; "
                        "jika mencurigakan, blokir lewat GPO Device Installation Restrictions atau nonaktifkan devnode."
                    ),
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    affected_object=f"{vid}:{pid}",
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="More than 1 HID interface present under one VID/PID, not on the allowlist.",
                    data_source=_INDICATOR_DATA_SOURCE,
                    potential_impact=(
                        "Low on its own; if combined with other indicators (unconfirmed sibling "
                        "interface, no stable serial), may warrant physical inspection."
                    ),
                    verify_command=verify_cmd,
                )
            )

    for d in hid_devices:
        if d.allowlist_match:
            continue
        if "&COL" in d.device_id.upper() and d.vendor_id and d.vendor_id.upper() in AUTHORIZED_VENDORS:
            continue
        if _is_generic_name(d.friendly_name) and d.manufacturer in (None, "", "(Standard system devices)"):
            verify_cmd = d.verify_command or f'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\{d.device_id}"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title="HID device with generic identification and no manufacturer string",
                    description=(
                        "Device reports a generic friendly name and no identifiable manufacturer. "
                        "This alone is common for inexpensive legitimate peripherals and is NOT "
                        "sufficient evidence of a malicious device."
                    ),
                    risk_level=RiskLevel.LOW,
                    confidence=ConfidenceLevel.POSSIBLE,
                    evidence=[d.device_id],
                    recommendation=(
                        "Korelasikan dengan inventaris fisik atau SetupAPI log. Jika perangkat tidak dikenal, nonaktifkan: "
                        f"Disable-PnpDevice -InstanceId '{d.device_id}' -Confirm:$false"
                    ),
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="FriendlyName matches a generic token AND Mfg is absent/generic.",
                    data_source=_INDICATOR_DATA_SOURCE,
                    potential_impact="Low on its own; common on legitimate inexpensive peripherals.",
                    verify_command=verify_cmd,
                )
            )

    findings.extend(_check_composite_hid_mass_storage(devices))
    findings.extend(_check_known_programmable_hardware(hid_devices, custom_programmable_hardware))
    findings.extend(_check_missing_serial(hid_devices))
    findings.extend(_check_spoofed_device_fingerprint(devices))

    deduped: list[Finding] = []
    merge_findings(deduped, findings)
    log.info("HID assessment: %d finding(s) generated from %d HID device(s).", len(deduped), len(hid_devices))
    return deduped


def _check_composite_hid_mass_storage(devices: list[USBDevice]) -> list[Finding]:
    """A single VID/PID presenting both a HID interface and a CONFIRMED
    mass-storage interface is a well-known BadUSB pattern (e.g. Rubber Ducky
    variants that also expose a payload/storage partition).

    "Confirmed" means the sibling interface's Windows driver Service name
    (registry-sourced, see usb_recon.py) matches a known mass-storage driver
    (USBSTOR/disk/cdrom/...) -- NOT merely "is not HID." A composite device
    is extremely common and legitimate (webcams: video+audio+HID buttons;
    card readers; many keyboards), so treating every non-HID sibling as
    "probably mass storage" was a direct false-positive source. This
    function now produces three distinct outcomes:
      - sibling driver CONFIRMED mass storage  -> High risk / Likely confidence
      - sibling driver confirmed something else (video/audio/print/etc.)
        -> no finding at all; this is expected, legitimate composite hardware
      - sibling driver could not be determined -> Low risk / Possible
        confidence only; the pattern is genuinely unconfirmed, not "probably
        true but downgraded.\""""
    findings: list[Finding] = []
    by_vid_pid: dict[tuple[str | None, str | None], list[USBDevice]] = {}
    for d in devices:
        if d.vendor_id and d.product_id:
            by_vid_pid.setdefault((d.vendor_id, d.product_id), []).append(d)

    for (vid, pid), group in by_vid_pid.items():
        if any(d.allowlist_match for d in group):
            continue
        hid_members = [d for d in group if d.is_hid]
        non_hid_members = [d for d in group if not d.is_hid]
        if not hid_members or not non_hid_members:
            continue

        confirmed_storage = [
            d for d in non_hid_members if (d.driver_service or "").lower() in MASS_STORAGE_DRIVER_SERVICES
        ]
        if confirmed_storage:
            verify_cmd = f'powershell -NoProfile -Command "Get-PnpDevice | Where-Object {{ $_.InstanceId -match \'VID_{vid}&PID_{pid}\' }} | Format-Table Status,Class,Service,FriendlyName,InstanceId -AutoSize"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title=f"Composite HID + confirmed mass-storage interface under VID_{vid}&PID_{pid}",
                    description=(
                        "This VID/PID exposes both a HID interface and a sibling interface whose Windows "
                        "driver (" + ", ".join(sorted({d.driver_service or '?' for d in confirmed_storage})) +
                        ") confirms it as mass storage -- the classic BadUSB/payload-partition pattern. "
                        "A small number of legitimate devices (e.g. some driver-delivery keyboards) also "
                        "do this, so this is reported at Likely confidence, not Confirmed."
                    ),
                    risk_level=RiskLevel.HIGH,
                    confidence=ConfidenceLevel.LIKELY,
                    evidence=[d.device_id for d in group],
                    recommendation=(
                        "Segera cabut dan inspeksi perangkat secara fisik. Jika tidak terotorisasi, blokir Hardware ID via GPO "
                        "dan jalankan isolasi endpoint atau nonaktifkan devnode: "
                        f"Get-PnpDevice | Where-Object {{ $_.InstanceId -match 'VID_{vid}&PID_{pid}' }} | Disable-PnpDevice -Confirm:$false"
                    ),
                    mitre_techniques=["T1200 (Hardware Additions)", "T1091 (Replication Through Removable Media)"],
                    affected_object=f"{vid}:{pid}",
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria=(
                        "HID interface present AND a sibling interface's driver Service name matches "
                        "a known mass-storage driver (USBSTOR/disk/cdrom/...)."
                    ),
                    data_source="Windows Registry: driver Service value per device node (via usb_recon)",
                    potential_impact=(
                        "If malicious, this pattern supports keystroke injection combined with a "
                        "payload/storage partition (classic BadUSB). Physical inspection recommended."
                    ),
                    verify_command=verify_cmd,
                )
            )
            continue

        undetermined = [d for d in non_hid_members if not d.driver_service]
        if undetermined:
            verify_cmd = f'powershell -NoProfile -Command "Get-PnpDevice | Where-Object {{ $_.InstanceId -match \'VID_{vid}&PID_{pid}\' }} | Format-List Status,Class,Service,InstanceId"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title=f"Composite HID device under VID_{vid}&PID_{pid}, sibling interface type unconfirmed",
                    description=(
                        "This VID/PID exposes a HID interface alongside a non-HID sibling whose driver "
                        "service could not be determined, so it is NOT confirmed as mass storage or "
                        "anything else risky -- this is reported only because the sibling's nature is "
                        "unknown, not because mass storage is suspected."
                    ),
                    risk_level=RiskLevel.LOW,
                    confidence=ConfidenceLevel.POSSIBLE,
                    evidence=[d.device_id for d in group],
                    recommendation="Korelasikan dengan inventaris fisik; jalankan ulang sebagai Administrator untuk membaca metadata Service lengkap.",
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    affected_object=f"{vid}:{pid}",
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="HID interface present AND a sibling interface's driver Service name is empty/unreadable.",
                    data_source="Windows Registry: driver Service value per device node (via usb_recon)",
                    potential_impact="Unconfirmed; no action implied beyond standard inventory correlation.",
                    verify_command=verify_cmd,
                )
            )
        # else: sibling driver is confirmed non-storage (video/audio/print/...)
        # -- legitimate composite hardware, intentionally no finding.
    return findings


def _check_known_programmable_hardware(
    hid_devices: list[USBDevice],
    custom_list: dict[tuple[str, str], str] | None = None,
) -> list[Finding]:
    reference = dict(KNOWN_PROGRAMMABLE_HID_VID_PID)
    if custom_list:
        reference.update(custom_list)
    findings: list[Finding] = []
    for d in hid_devices:
        if d.allowlist_match or not (d.vendor_id and d.product_id):
            continue
        board = reference.get((d.vendor_id.upper(), d.product_id.upper()))
        if board:
            verify_cmd = d.verify_command or f'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\{d.device_id}"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title=f"VID/PID matches known programmable HID hardware ({board})",
                    description=(
                        f"This device's VID/PID is commonly associated with {board}, a programmable "
                        "microcontroller platform frequently used both by legitimate developers/makers "
                        "and in keystroke-injection ('BadUSB') tooling. Several of these VID/PIDs (e.g. "
                        "the 16C0 vendor ID) are shared, unlicensed IDs used by thousands of unrelated "
                        "legitimate open-source hardware projects, so a standalone match is weak, low-"
                        "severity evidence -- it does not indicate malicious firmware is present."
                    ),
                    risk_level=RiskLevel.LOW,
                    confidence=ConfidenceLevel.POSSIBLE,
                    evidence=[d.device_id],
                    recommendation=(
                        "Verifikasi kepemilikan perangkat (dev board resmi vs implant tidak dikenal). Jika tidak sah, "
                        f"blokir Hardware ID via GPO atau jalankan: Disable-PnpDevice -InstanceId '{d.device_id}' -Confirm:$false"
                    ),
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria=f"VID:PID matches reference list entry ({board}).",
                    data_source=_INDICATOR_DATA_SOURCE,
                    potential_impact="Weak on its own; many legitimate maker/dev boards share these VID/PIDs.",
                    verify_command=verify_cmd,
                )
            )
    return findings


def _check_missing_serial(hid_devices: list[USBDevice]) -> list[Finding]:
    """A HID device with no usable (stable, hardware-assigned) serial number
    is harder to track across connects/disconnects and is common on low-
    cost/re-flashed hardware, but is also common on many legitimate low-cost
    peripherals -- Possible only.

    Uses has_stable_serial rather than a bare truthiness check on
    serial_number: usb_recon now always populates serial_number with the raw
    Windows instance-id tail (even when it's a generated placeholder, so
    that data is never discarded), so serial_number alone can no longer
    distinguish "no serial" from "has a serial." has_stable_serial carries
    that distinction explicitly."""
    findings: list[Finding] = []
    for d in hid_devices:
        if d.allowlist_match:
            continue
        dev_id_upper = d.device_id.upper()
        # Child collections (&COL), composite sub-interfaces (&MI_), and internal ACPI/I2C HID nodes
        # (HID\INTC..., HID\DELL..., without USB VID) are OS/motherboard nodes, not external USB missing serial.
        if "&COL" in dev_id_upper or "&MI_" in dev_id_upper:
            continue
        if not d.vendor_id and dev_id_upper.startswith("HID\\"):
            continue
        if not d.has_stable_serial:
            verify_cmd = d.verify_command or f'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\{d.device_id}"'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title="HID device has no usable serial number",
                    description=(
                        "No distinguishable serial number was recovered for this HID device, making it "
                        "harder to track across connect/disconnect events. This is common on both "
                        "inexpensive legitimate peripherals and re-flashed/spoofed hardware."
                    ),
                    risk_level=RiskLevel.LOW,
                    confidence=ConfidenceLevel.POSSIBLE,
                    evidence=[d.device_id],
                    recommendation="Tidak perlu tindakan khusus kecuali muncul bersamaan dengan indikator anomali lain pada perangkat yang sama.",
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="has_stable_serial is False (Windows-generated instance ID, not a hardware serial).",
                    data_source=_INDICATOR_DATA_SOURCE,
                    potential_impact="Low on its own; common on inexpensive legitimate peripherals.",
                    verify_command=verify_cmd,
                )
            )
    return findings


def _check_spoofed_device_fingerprint(devices: list[USBDevice]) -> list[Finding]:
    """Heuristic fingerprinting to flag devices with mismatched vendor claims or
    driver anomalies indicative of BadUSB / hardware masquerading."""
    findings: list[Finding] = []
    for d in devices:
        if d.allowlist_match:
            continue
        fp = DeviceFingerprinter.fingerprint(d)
        if fp.is_spoofed:
            conf = ConfidenceLevel.LIKELY if fp.spoof_score >= 0.7 else ConfidenceLevel.POSSIBLE
            verify_cmd = d.verify_command or f'powershell -NoProfile -Command "Get-PnpDevice -InstanceId \'{d.device_id}\' | Format-List *; reg query \\"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\{d.device_id}\\""'
            findings.append(
                Finding(
                    module="hid_assessment",
                    title=f"Inconsistent USB hardware fingerprint ({fp.canonical_vendor or 'Spoofed OEM'})",
                    description=(
                        f"Heuristic fingerprinting identified hardware descriptor anomalies on this device "
                        f"(spoof risk score: {int(fp.spoof_score * 100)}%). Anomalies observed: "
                        + "; ".join(fp.anomalies)
                    ),
                    risk_level=fp.recommended_risk,
                    confidence=conf,
                    evidence=[d.device_id] + fp.anomalies,
                    recommendation=(
                        "Segera cabut & audit fisik perangkat. Periksa apakah mikrokontroler (ESP32-S3 / Teensy / Arduino) "
                        f"menyamar sebagai perangkat bermerek. Isolasi via: Disable-PnpDevice -InstanceId '{d.device_id}' -Confirm:$false"
                    ),
                    mitre_techniques=["T1200 (Hardware Additions)", "T1036 (Masquerading)"],
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="DeviceFingerprinter detected brand claim mismatch, serial pattern, or driver conflict.",
                    data_source=_INDICATOR_DATA_SOURCE,
                    potential_impact="Device could be an unauthorized hardware implant executing keystrokes or exfiltration.",
                    verify_command=verify_cmd,
                )
            )
    return findings
