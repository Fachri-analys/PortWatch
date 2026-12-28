"""Offline USB Vendor ID (VID) lookup for hardware attribution.

Reduces "Unknown Vendor" noise on legitimate peripherals without requiring
internet access, and supports loading an external `usb.ids` file if present.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

BUILTIN_USB_VENDORS: dict[str, str] = {
    "045E": "Microsoft Corp.",
    "046D": "Logitech, Inc.",
    "04CA": "Lite-On Technology Corp.",
    "04F2": "Chicony Electronics Co., Ltd",
    "04F3": "Elan Microelectronics Corp.",
    "05AC": "Apple, Inc.",
    "06CB": "Synaptics, Inc.",
    "0781": "SanDisk Corp.",
    "090C": "Silicon Motion, Inc.",
    "0951": "Kingston Technology",
    "0B05": "ASUSTek Computer, Inc.",
    "0BDA": "Realtek Semiconductor Corp.",
    "0CF3": "Qualcomm Atheros Communications",
    "0E8D": "MediaTek Inc.",
    "103C": "HP, Inc.",
    "1050": "Yubico.com",
    "1058": "Western Digital Technologies, Inc.",
    "0BC2": "Seagate RSS LLC",
    "1532": "Razer USA, Ltd",
    "17EF": "Lenovo",
    "1B1C": "Corsair",
    "1B4F": "SparkFun Electronics",
    "1038": "SteelSeries ApS",
    "1A86": "QinHeng Electronics (CH340/CH341)",
    "10C4": "Silicon Labs (CP210x)",
    "0403": "Future Technology Devices International (FTDI)",
    "067B": "Prolific Technology, Inc.",
    "16C0": "Van Ooijen Technische Informatica (Teensy)",
    "2341": "Arduino SA",
    "2E8A": "Raspberry Pi",
    "303A": "Espressif Systems",
    "3434": "Keychron",
    "413C": "Dell Computer Corp.",
    "8087": "Intel Corp.",
    "04E8": "Samsung Electronics Co., Ltd",
    "2109": "VIA Labs, Inc.",
    "05E3": "Genesys Logic, Inc.",
    "0424": "Microchip Technology, Inc.",
    "291A": "Anker Technology Co., Ltd",
    "2B89": "UGREEN Group Ltd",
}


def load_usb_ids_file(path: Path) -> dict[str, str]:
    """Parse a standard Linux/usb.ids file into a {VID_HEX: Vendor Name} dict."""
    vendors: dict[str, str] = {}
    if not path.exists():
        return vendors
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not raw_line or raw_line.startswith(("#", "\t", " ")):
                continue
            parts = raw_line.split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 4:
                vid = parts[0].upper()
                if all(c in "0123456789ABCDEF" for c in vid):
                    vendors[vid] = parts[1].strip()
    except OSError:
        return vendors
    return vendors


def lookup_vendor_name(vendor_id: Optional[str], extra_vendors: Optional[dict[str, str]] = None) -> Optional[str]:
    """Resolve a 4-hex-digit USB Vendor ID to an offline vendor name."""
    if not vendor_id:
        return None
    vid = vendor_id.strip().upper()
    if extra_vendors and vid in extra_vendors:
        return extra_vendors[vid]
    return BUILTIN_USB_VENDORS.get(vid)
