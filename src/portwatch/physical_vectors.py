"""Non-USB Physical & Wireless Peripheral Attack Vector Checks.

Covers physical/short-range vectors often missed by USB-only tools:
  1. Thunderbolt / PCIe DMA Protection posture (DmaGuardPolicy / DeviceInstall).
  2. Bluetooth HID devices (BTHENUM\\ / BTH\\) outside allowlist (keystroke spoofing).
  3. Internal SD/MMC card readers (sffdisk / sffp_mmc) that bypass USBSTOR rules.
"""
from __future__ import annotations

import sys
from typing import Optional

from .logging_setup import get_logger
from .models import ConfidenceLevel, Finding, FindingType, RiskLevel, USBDevice, merge_findings

log = get_logger()

_DATA_SOURCE = "Windows Registry (DmaGuard) + PnP Bus Enumeration (BTH/SD)"
_SD_SERVICES = {"sffdisk", "sffp_mmc", "sdstor"}


def check_dma_protection_status(*, use_mock: bool = False) -> Optional[Finding]:
    """Check whether Windows Kernel DMA Protection / DmaGuard policy is enforced."""
    if use_mock:
        return Finding(
            module="physical_vectors",
            title="Proteksi DMA Thunderbolt/PCIe Belum Terkonfigurasi (Mock)",
            description="Kebijakan DmaGuardPolicy tidak ditemukan pada registry sehingga port Thunderbolt/USB4 berisiko terhadap DMA attack.",
            risk_level=RiskLevel.MEDIUM,
            confidence=ConfidenceLevel.LIKELY,
            affected_object="HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel\\DmaGuard",
            finding_type=FindingType.CONFIGURATION,
            assessment_criteria="DeviceEnumerationPolicy == 0 or 1 (Block external DMA until login).",
            data_source=_DATA_SOURCE,
            evidence=["DmaGuardPolicy key absent (mock)"],
            mitre_techniques=["T1200 (Hardware Additions)"],
            potential_impact="Perangkat PCIe/Thunderbolt jahat dapat membaca memori fisik host saat layar terkunci.",
            recommendation="Aktifkan GPO 'Enumeration policy for external devices incompatible with Kernel DMA Protection' ke Block All (0).",
            verify_command='reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel\\DmaGuard"',
        )
    if sys.platform != "win32":
        return None

    try:
        import winreg  # type: ignore
        key_path = r"SOFTWARE\Policies\Microsoft\Windows\Kernel\DmaGuard"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
                val, _ = winreg.QueryValueEx(k, "DeviceEnumerationPolicy")
                if int(val) in (0, 1):
                    return None
        except FileNotFoundError:
            return Finding(
                module="physical_vectors",
                title="Kebijakan Kernel DMA Protection (DmaGuard) Belum Ditetapkan",
                description=(
                    "Nilai registry DeviceEnumerationPolicy tidak ditemukan. Pada laptop dengan port Thunderbolt/USB4, "
                    "perangkat PCIe eksternal dapat berisiko melakukan DMA memory read saat lock screen."
                ),
                risk_level=RiskLevel.LOW,
                confidence=ConfidenceLevel.POSSIBLE,
                affected_object="HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel\\DmaGuard",
                finding_type=FindingType.CONFIGURATION,
                assessment_criteria="DeviceEnumerationPolicy present and set to 0 or 1.",
                data_source=_DATA_SOURCE,
                evidence=[f"Registry path not configured: HKLM\\{key_path}"],
                mitre_techniques=["T1200 (Hardware Additions)"],
                potential_impact="Risiko akses memori DMA fisik jika host memiliki port Thunderbolt/USB4 aktif tanpa BitLocker+DmaGuard.",
                recommendation="Tetapkan GPO Kernel DMA Protection (DeviceEnumerationPolicy = 0 atau 1) pada perangkat laptop korporat.",
                verify_command='reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel\\DmaGuard" /v DeviceEnumerationPolicy',
            )
    except Exception as exc:
        log.debug("DMA protection check skipped: %s", exc)
    return None


def analyze_non_usb_physical_vectors(
    devices: list[USBDevice],
    *,
    use_mock: bool = False,
) -> list[Finding]:
    """Detect non-USB physical vectors: DMA posture, Bluetooth HID, and SD/MMC readers."""
    raw_findings: list[Finding] = []

    dma_finding = check_dma_protection_status(use_mock=use_mock)
    if dma_finding:
        raw_findings.append(dma_finding)

    for d in devices:
        if d.allowlist_match is True:
            continue
        is_active = (d.status or "").strip().upper() == "OK"
        if not is_active:
            continue

        dev_up = (d.device_id or "").upper()
        svc_low = (d.driver_service or "").strip().lower()

        if d.is_hid and dev_up.startswith(("BTH\\", "BTHENUM\\")):
            raw_findings.append(
                Finding(
                    module="physical_vectors",
                    title=f"Perangkat Bluetooth HID Aktif di Luar Allowlist ({d.friendly_name})",
                    description=(
                        f"Perangkat input Bluetooth '{d.friendly_name}' aktif tanpa allowlist; "
                        "serangan HID nirkabel (Bluetooth BadUSB) dapat menyuntikkan keystroke tanpa kabel."
                    ),
                    risk_level=RiskLevel.MEDIUM,
                    confidence=ConfidenceLevel.POSSIBLE,
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="Active Bluetooth HID (BTH/BTHENUM, Status=OK) not in allowlist.",
                    data_source=_DATA_SOURCE,
                    evidence=[f"Device ID: {d.device_id}", f"Status: {d.status}"],
                    mitre_techniques=["T1200 (Hardware Additions)"],
                    potential_impact="Perangkat Bluetooth HID tak dikenal dapat mengirim input keyboard/mouse secara nirkabel.",
                    recommendation="Pastikan perangkat Bluetooth yang terpasang adalah periferal milik pengguna yang sah.",
                    verify_command=f"Get-PnpDevice -InstanceId '{d.device_id}' | Format-List FriendlyName,Status,Class",
                )
            )

        if svc_low in _SD_SERVICES or dev_up.startswith("SD\\"):
            raw_findings.append(
                Finding(
                    module="physical_vectors",
                    title=f"Card Reader SD/MMC Aktif (Bypass USBSTOR) ({d.friendly_name})",
                    description=(
                        f"Pembaca kartu SD/MMC '{d.friendly_name}' (Service: {d.driver_service or 'SD'}) aktif; "
                        "media SD dapat melewati blokir USBSTOR biasa."
                    ),
                    risk_level=RiskLevel.MEDIUM,
                    confidence=ConfidenceLevel.LIKELY,
                    affected_object=d.device_id,
                    finding_type=FindingType.INDICATOR,
                    assessment_criteria="Active SD/MMC storage controller outside allowlist.",
                    data_source=_DATA_SOURCE,
                    evidence=[f"Device ID: {d.device_id}", f"Service: {d.driver_service}"],
                    mitre_techniques=["T1052.001 (Exfiltration Over Physical Medium)"],
                    potential_impact="Penyalinan data ke kartu SD/microSD dapat melewati aturan yang hanya memblokir driver USBSTOR.",
                    recommendation="Terapkan GPO Deny_Write pada seluruh kelas Removable Storage Devices, bukan hanya USBSTOR.",
                    verify_command=f"Get-PnpDevice -InstanceId '{d.device_id}' | Format-List FriendlyName,Status,Service",
                )
            )

    deduped: list[Finding] = []
    merge_findings(deduped, raw_findings)
    return deduped
