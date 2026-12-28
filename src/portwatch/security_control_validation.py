"""Security Control Validation.

Purpose
-------
Check a focused set of Windows security configuration items relevant to
USB/HID threat exposure and general endpoint hardening, comparing observed
state against an expected (secure) baseline.

Prerequisites
-------------
Windows 10/11. Administrator privileges are NOT required for any check in
this module -- every check (registry reads, PowerShell cmdlets, service
status) is readable at standard-user level on a default Windows
installation. Running elevated does not change these checks' behavior;
it does NOT unlock additional detail here (unlike, say, the Security Event
Log in event_investigation.py). A check still degrades to UNKNOWN rather
than failing the whole module if a query is refused or a dependency is
unavailable for any other reason (non-default AD/GPO restrictions, missing
PowerShell module, non-Windows platform).

Input
-----
None required for the default baseline. Each check's expected value can be
overridden per organization via the `baseline` dict passed to
`run_all_checks(baseline=...)` -- see DEFAULT_BASELINE below for the keys
accepted. This is additive/optional; omitting it preserves the previous
fixed-baseline behavior.

Process
-------
Read-only queries via PowerShell cmdlets (Get-MpComputerStatus,
Get-BitLockerVolume, Get-NetFirewallProfile, Get-Service, Get-ItemProperty
for registry-based policies) and registry checks for: Autorun/Autoplay
policy, Defender real-time protection, BitLocker status, USB storage
write-protection policy, removable-storage installation restriction
policy, UAC, SMBv1, RDP NLA, Windows Firewall (Domain/Private/Public
profiles individually), WDigest credential caching, and Windows Update
(wuauserv service status + days since last successful install).

Output
------
list[ControlCheckResult]. `compliant` is tri-state (True/False/None) for
backward compatibility; `status` is the authoritative four-state result
(ControlStatus: PASS/FAIL/UNKNOWN/NOT_APPLICABLE -- see its docstring in
models.py). A query failure, access-denial, or unavailable data source
NEVER produces compliant=False/status=FAIL; it produces status=UNKNOWN.
A control whose precondition does not hold on this system (e.g. RDP NLA
when RDP is not configured) produces status=NOT_APPLICABLE -- distinct
from UNKNOWN, since the check completed and the question itself does not
apply, rather than being unanswerable.

Error handling
--------------
Each check is isolated with its own try/except; a failed check records
compliant=None / observed_state explaining why, rather than raising or
silently treating the failure as a policy violation.
"""
from __future__ import annotations

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from enum import Enum

from .logging_setup import get_logger
from .models import ControlCheckResult, ControlStatus, RiskLevel

log = get_logger()

_PS_TIMEOUT_SECONDS = 20


class _QueryOutcome(str, Enum):
    """Internal: distinguishes *why* a registry/PowerShell query returned no
    usable value, so callers can tell "checked, value absent" (which may
    still be a meaningful secure-or-insecure default) apart from "could not
    check at all" (always Unknown, never a violation)."""

    OK = "ok"  # value was read successfully
    NOT_SET = "not_set"  # queried successfully; the value/key does not exist
    ACCESS_DENIED = "access_denied"  # query reached the system but was refused
    UNAVAILABLE = "unavailable"  # non-Windows, missing dependency, or the query itself failed/timed out


def _run_powershell(command: str) -> tuple[str | None, _QueryOutcome]:
    if sys.platform != "win32":
        return None, _QueryOutcome.UNAVAILABLE
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=_PS_TIMEOUT_SECONDS,
            shell=False,
        )
        if result.returncode != 0:
            stderr = (result.stderr or "").lower()
            outcome = _QueryOutcome.ACCESS_DENIED if "denied" in stderr or "access" in stderr else _QueryOutcome.UNAVAILABLE
            log.debug("PowerShell command failed (%s): %s", command, result.stderr.strip())
            return None, outcome
        output = result.stdout.strip()
        if not output:
            return None, _QueryOutcome.NOT_SET
        return output, _QueryOutcome.OK
    except subprocess.TimeoutExpired as exc:
        log.debug("PowerShell command timed out (%s): %s", command, exc)
        return None, _QueryOutcome.UNAVAILABLE
    except OSError as exc:
        log.debug("PowerShell command error (%s): %s", command, exc)
        return None, _QueryOutcome.UNAVAILABLE


def _reg_dword(hive_path: str, value_name: str) -> tuple[int | None, _QueryOutcome]:
    if sys.platform != "win32":
        return None, _QueryOutcome.UNAVAILABLE
    try:
        import winreg
    except ImportError:
        return None, _QueryOutcome.UNAVAILABLE

    try:
        root, sub = hive_path.split("\\", 1)
        hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[root]
        with winreg.OpenKey(hive, sub) as key:
            try:
                value, _ = winreg.QueryValueEx(key, value_name)
                return int(value), _QueryOutcome.OK
            except FileNotFoundError:
                return None, _QueryOutcome.NOT_SET
            except PermissionError:
                return None, _QueryOutcome.ACCESS_DENIED
            except (OSError, ValueError):
                return None, _QueryOutcome.UNAVAILABLE
    except PermissionError:
        return None, _QueryOutcome.ACCESS_DENIED
    except FileNotFoundError:
        return None, _QueryOutcome.NOT_SET
    except (OSError, KeyError):
        return None, _QueryOutcome.UNAVAILABLE


def _unknown_result(
    control_name,
    category,
    expected_state,
    outcome: _QueryOutcome,
    extra_evidence: str = "",
    *,
    data_source: str = "",
    verify_command: str = "",
    explanation: str = "",
    recommendation: str = "",
) -> ControlCheckResult:
    reason = {
        _QueryOutcome.NOT_SET: "Value/key not present (queried successfully).",
        _QueryOutcome.ACCESS_DENIED: "Access denied -- insufficient privileges to query this setting.",
        _QueryOutcome.UNAVAILABLE: "Could not be queried (non-Windows, dependency unavailable, or the query failed/timed out).",
    }.get(outcome, "Could not be determined.")
    return ControlCheckResult(
        control_name=control_name,
        category=category,
        expected_state=expected_state,
        observed_state=f"Unknown -- {reason}",
        compliant=None,
        risk_level=RiskLevel.INFO,
        evidence=extra_evidence or reason,
        recommendation=recommendation or "Jalankan ulang sebagai Administrator atau verifikasi manual lewat Verify Command.",
        status=ControlStatus.UNKNOWN,
        data_source=data_source,
        verify_command=verify_command,
        explanation=explanation,
    )


def _not_applicable_result(
    control_name,
    category,
    expected_state,
    observed_state,
    reason: str,
    *,
    data_source: str = "",
    verify_command: str = "",
    explanation: str = "",
) -> ControlCheckResult:
    """Used when the check completed successfully but the control's
    precondition does not hold on this system (e.g. RDP NLA when RDP
    itself is not configured) -- distinct from UNKNOWN, where the check
    itself could not be completed."""
    return ControlCheckResult(
        control_name=control_name,
        category=category,
        expected_state=expected_state,
        observed_state=observed_state,
        compliant=None,
        risk_level=RiskLevel.INFO,
        evidence=reason,
        recommendation="",
        status=ControlStatus.NOT_APPLICABLE,
        data_source=data_source,
        verify_command=verify_command,
        explanation=explanation,
    )


# Default secure-baseline expected values. Each key can be overridden via
# run_all_checks(baseline={...}) to match organizational policy without
# editing source code; checks fall back to these values for any key not
# supplied. Values mean: int = exact DWORD match; special string values are
# documented per key below.
DEFAULT_BASELINE: dict[str, object] = {
    "autorun_nodrivetype": 0xFF,            # NoDriveTypeAutoRun
    "removable_storage_deny_write": None,   # Deny_Write: None = "not required by policy" (Unknown-if-absent is fine)
    "require_removable_storage_write_block": False,  # if True, absence of Deny_Write=1 is Non-compliant, not Unknown
    "uac_enable_lua": 1,
    "smbv1_must_be_disabled": True,
    "rdp_require_nla": True,
    "firewall_profiles_required_enabled": True,  # applies to Domain/Private/Public
    "wdigest_allow_credential_caching": False,
    "windows_update_max_days_stale": 35,  # days since last successful install before flagged non-compliant
}


def check_autorun_policy(baseline: dict | None = None) -> ControlCheckResult:
    baseline = {**DEFAULT_BASELINE, **(baseline or {})}
    name, category = "Autorun/Autoplay restriction", "USB/Removable Media"
    expected = f"NoDriveTypeAutoRun = {hex(baseline['autorun_nodrivetype'])}"
    src = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun"
    vcmd = r'reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun'
    expl = "Mencegah eksekusi otomatis atau AutoPlay saat media USB/removable terpasang (mitigasi MITRE T1091)."
    remed = f'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d {baseline["autorun_nodrivetype"]} /f'

    value, outcome = _reg_dword(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
    if outcome == _QueryOutcome.NOT_SET:
        value, outcome = _reg_dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
        if outcome == _QueryOutcome.OK:
            src = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun"

    if outcome == _QueryOutcome.OK:
        compliant = value == baseline["autorun_nodrivetype"]
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=hex(value),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.MEDIUM,
            evidence=f"NoDriveTypeAutoRun={hex(value)}",
            recommendation="" if compliant else f"Nonaktifkan Autorun pada semua tipe drive via GPO atau: {remed}",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(
        name, category, expected, outcome,
        extra_evidence="Policy key NoDriveTypeAutoRun belum ditetapkan eksplisit di HKLM/HKCU (Windows 10/11 memblokir USB autorun.inf secara default kernel, tetapi baseline hardening menyarankan GPO eksplisit).",
        data_source=src, verify_command=vcmd, explanation=expl,
        recommendation=f"Tetapkan GPO eksplisit untuk memastikan proteksi lintas sesi: {remed}",
    )


def check_removable_storage_write_policy(baseline: dict | None = None) -> ControlCheckResult:
    baseline = {**DEFAULT_BASELINE, **(baseline or {})}
    value, outcome = _reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices", "Deny_Write")
    name, category = "Removable storage write restriction", "USB/Removable Media"
    expected = "Deny_Write = 1 (only if required by organizational policy)"
    src = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\Deny_Write"
    vcmd = r'reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" /v Deny_Write'
    expl = "Memblokir penulisan data ke media penyimpanan USB eksternal untuk mencegah eksfiltrasi data (MITRE T1052.001)."

    if outcome == _QueryOutcome.OK:
        compliant = value == 1
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=str(value),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.LOW,
            evidence=f"Deny_Write={value}",
            recommendation="" if compliant else r'Jika kebijakan mewajibkan blokir tulis USB, set Deny_Write=1 via GPO atau: reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" /v Deny_Write /t REG_DWORD /d 1 /f',
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    if outcome == _QueryOutcome.NOT_SET:
        if baseline["require_removable_storage_write_block"]:
            return ControlCheckResult(
                control_name=name, category=category, expected_state=expected, observed_state="Not configured",
                compliant=False, risk_level=RiskLevel.LOW, evidence="Deny_Write not set; organizational baseline requires it.",
                recommendation=r'Terapkan blokir tulis USB via GPO Removable Storage Access atau: reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" /v Deny_Write /t REG_DWORD /d 1 /f',
                data_source=src, verify_command=vcmd, explanation=expl,
            )
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state="Not configured (no policy requires it)",
            compliant=True, risk_level=RiskLevel.INFO, evidence="Deny_Write not set; not required by the active baseline.",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(name, category, expected, outcome, data_source=src, verify_command=vcmd, explanation=expl)


def check_defender_realtime_protection(baseline: dict | None = None) -> ControlCheckResult:
    output, outcome = _run_powershell("(Get-MpComputerStatus).RealTimeProtectionEnabled")
    name, category, expected = "Microsoft Defender real-time protection", "Endpoint Protection", "True"
    src = "PowerShell: (Get-MpComputerStatus).RealTimeProtectionEnabled"
    vcmd = 'powershell -NoProfile -Command "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMRunningMode"'
    expl = "Pemantauan real-time mendeteksi payload dropper/skrip berbahaya sesaat setelah media USB atau file dieksekusi."
    if outcome != _QueryOutcome.OK:
        return _unknown_result(
            name, category, expected, outcome, "Get-MpComputerStatus did not return usable data.",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    compliant = output.strip().lower() == "true"
    return ControlCheckResult(
        control_name=name, category=category, expected_state=expected, observed_state=output.strip(),
        compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
        evidence=f"RealTimeProtectionEnabled={output.strip()}",
        recommendation="" if compliant else "Aktifkan kembali proteksi real-time via Admin PowerShell: Set-MpPreference -DisableRealtimeMonitoring $false (atau verifikasi EDR pihak ketiga aktif).",
        data_source=src, verify_command=vcmd, explanation=expl,
    )


def check_bitlocker_status(baseline: dict | None = None) -> ControlCheckResult:
    name, category, expected = "BitLocker drive encryption (system volume)", "Data Protection", "On"
    src = "PowerShell: (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus"
    vcmd = 'powershell -NoProfile -Command "Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionMethod" & manage-bde -status %SystemDrive%'
    expl = "Enkripsi disk penuh melindungi data sistem dan kredensial dari akses offline jika perangkat hilang atau dicuri."
    output, outcome = _run_powershell("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus")
    if outcome == _QueryOutcome.OK and output and output.strip():
        compliant = "1" in output or "on" in output.lower()
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=output.strip(),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.MEDIUM,
            evidence=f"ProtectionStatus={output.strip()}",
            recommendation="" if compliant else "Aktifkan BitLocker pada drive sistem: Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -RecoveryPasswordProtector",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    if outcome == _QueryOutcome.ACCESS_DENIED:
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected,
            observed_state="Access Denied (requires Administrator privilege to query BitLocker encryption)",
            compliant=None, risk_level=RiskLevel.INFO,
            evidence="WMI BitLocker namespace query requires elevated administrator rights.",
            recommendation="Jalankan PortWatch sebagai Administrator atau jalankan 'manage-bde -status C:' di elevated prompt untuk memverifikasi enkripsi disk.",
            status=ControlStatus.UNKNOWN,
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(name, category, expected, outcome, data_source=src, verify_command=vcmd, explanation=expl)


def check_uac_enabled(baseline: dict | None = None) -> ControlCheckResult:
    baseline = {**DEFAULT_BASELINE, **(baseline or {})}
    value, outcome = _reg_dword(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    name, category, expected = "User Account Control (UAC)", "Access Control", f"EnableLUA = {baseline['uac_enable_lua']}"
    src = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA"
    vcmd = r'reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA'
    expl = "Membatasi proses berjalan dengan hak Administrator tanpa persetujuan eksplisit untuk meredam eskalasi privilese."
    if outcome != _QueryOutcome.OK:
        return _unknown_result(name, category, expected, outcome, data_source=src, verify_command=vcmd, explanation=expl)
    compliant = value == baseline["uac_enable_lua"]
    return ControlCheckResult(
        control_name=name, category=category, expected_state=expected, observed_state=str(value),
        compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
        evidence=f"EnableLUA={value}",
        recommendation="" if compliant else r'Aktifkan UAC segera: reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 1 /f (memerlukan reboot).',
        data_source=src, verify_command=vcmd, explanation=expl,
    )


def check_smbv1_enabled(baseline: dict | None = None) -> ControlCheckResult:
    name, category, expected = "SMBv1 protocol", "Network Protocol Hardening", "Disabled"
    src = r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10\Start | LanmanServer\Parameters\SMB1"
    vcmd = r'reg query "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" /v Start & powershell -NoProfile -Command "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol"'
    expl = "Menonaktifkan protokol lawas SMBv1 untuk mencegah penyebaran worm jaringan seperti EternalBlue/WannaCry."

    start_val, outcome = _reg_dword(r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
    if outcome == _QueryOutcome.NOT_SET or start_val == 4:
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected,
            observed_state="Disabled / Uninstalled (mrxsmb10 driver absent, secure default on modern Windows)",
            compliant=True, risk_level=RiskLevel.INFO,
            evidence="mrxsmb10 service key absent or disabled (Start=4)",
            recommendation="",
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    smb1_param, smb1_outcome = _reg_dword(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    if smb1_outcome == _QueryOutcome.OK and smb1_param == 0:
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected,
            observed_state="Disabled (LanmanServer SMB1=0)",
            compliant=True, risk_level=RiskLevel.INFO,
            evidence="LanmanServer\\Parameters\\SMB1=0",
            recommendation="",
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    output, outcome = _run_powershell(
        "(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue).State"
    )
    if outcome != _QueryOutcome.OK:
        return _unknown_result(name, category, expected, outcome, "Could not query SMB1Protocol state.", data_source=src, verify_command=vcmd, explanation=expl)
    compliant = "disabled" in output.strip().lower()
    return ControlCheckResult(
        control_name=name, category=category, expected_state=expected, observed_state=output.strip(),
        compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
        evidence=f"SMB1Protocol state={output.strip()}",
        recommendation="" if compliant else "Nonaktifkan fitur SMBv1 segera via Admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
        data_source=src, verify_command=vcmd, explanation=expl,
    )


def check_rdp_network_level_authentication(baseline: dict | None = None) -> ControlCheckResult:
    src = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication"
    vcmd = r'reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication'
    expl = "Mewajibkan autentikasi NLA sebelum sesi penuh RDP dibuat guna mengurangi paparan pre-auth exploit (BlueKeep)."
    value, outcome = _reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"
    )
    name, category, expected = "RDP Network Level Authentication (NLA)", "Remote Access", "UserAuthentication = 1"
    if outcome == _QueryOutcome.OK:
        compliant = value == 1
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=str(value),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.MEDIUM,
            evidence=f"UserAuthentication={value}",
            recommendation="" if compliant else r'Aktifkan NLA untuk RDP: reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication /t REG_DWORD /d 1 /f',
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    if outcome == _QueryOutcome.NOT_SET:
        return _not_applicable_result(
            name, category, expected,
            observed_state="Not configured (RDP connection settings not present -- RDP does not appear to be in use)",
            reason="UserAuthentication key not present; NLA requirement does not apply when RDP is not configured.",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(name, category, expected, outcome, data_source=src, verify_command=vcmd, explanation=expl)


def _firewall_profile_check(profile_name: str, registry_subkey: str) -> ControlCheckResult:
    """One Windows Firewall profile (Domain, Private, or Public), queried
    from its authoritative live source (Get-NetFirewallProfile) first, with
    a registry-policy fallback only when PowerShell is unavailable."""
    name = f"Windows Firewall ({profile_name} profile)"
    category, expected = "Network Protection", "Enabled = True"
    src = f"PowerShell: (Get-NetFirewallProfile -Profile {profile_name}).Enabled"
    vcmd = f'powershell -NoProfile -Command "Get-NetFirewallProfile -Profile {profile_name} | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction"'
    expl = f"Memfilter lalu lintas jaringan masuk/keluar pada profil {profile_name} untuk mencegah koneksi C2 dan lateral movement."

    ps_output, ps_outcome = _run_powershell(f"(Get-NetFirewallProfile -Profile {profile_name}).Enabled")
    if ps_outcome == _QueryOutcome.OK:
        compliant = ps_output.strip() in ("True", "1")
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=ps_output.strip(),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
            evidence=f"Get-NetFirewallProfile -Profile {profile_name} -> Enabled={ps_output.strip()}",
            recommendation="" if compliant else f"Aktifkan Windows Firewall profil {profile_name}: Set-NetFirewallProfile -Profile {profile_name} -Enabled True",
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    reg_path = rf"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{registry_subkey}"
    value, reg_outcome = _reg_dword(reg_path, "EnableFirewall")
    if reg_outcome == _QueryOutcome.OK:
        compliant = value == 1
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=str(value),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
            evidence=f"Registry fallback: {registry_subkey}\\EnableFirewall={value} (PowerShell query unavailable)",
            recommendation="" if compliant else f"Aktifkan Windows Firewall profil {profile_name}: Set-NetFirewallProfile -Profile {profile_name} -Enabled True",
            data_source=f"{reg_path}\\EnableFirewall", verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(
        name, category, expected,
        reg_outcome if ps_outcome == _QueryOutcome.UNAVAILABLE else ps_outcome,
        data_source=src, verify_command=vcmd, explanation=expl,
    )


def check_firewall_domain_profile(baseline: dict | None = None) -> ControlCheckResult:
    return _firewall_profile_check("Domain", "DomainProfile")


def check_firewall_private_profile(baseline: dict | None = None) -> ControlCheckResult:
    return _firewall_profile_check("Private", "StandardProfile")


def check_firewall_public_profile(baseline: dict | None = None) -> ControlCheckResult:
    return _firewall_profile_check("Public", "PublicProfile")


def check_windows_update_status(baseline: dict | None = None) -> ControlCheckResult:
    """Checks whether the Windows Update service (wuauserv) is running and updates are current."""
    baseline = {**DEFAULT_BASELINE, **(baseline or {})}
    max_days_stale = baseline["windows_update_max_days_stale"]
    name, category = "Windows Update", "Patch Management"
    expected = f"wuauserv running AND updates maintained within {max_days_stale} day(s)"
    src = "PowerShell: Get-Service wuauserv & Update History (LastSuccessTime / Get-HotFix)"
    vcmd = 'powershell -NoProfile -Command "Get-Service wuauserv; Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3 HotFixID,Description,InstalledOn"'
    expl = "Memastikan patch keamanan sistem operasi mutakhir agar kerentanan lokal dan remote (privilege escalation) tertutup."

    service_output, service_outcome = _run_powershell("(Get-Service -Name wuauserv -ErrorAction SilentlyContinue).Status")
    if service_outcome != _QueryOutcome.OK or not service_output:
        return _unknown_result(name, category, expected, service_outcome, data_source=src, verify_command=vcmd, explanation=expl)

    service_status = service_output.strip()
    if service_status.lower() != "running":
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected,
            observed_state=f"service={service_status}",
            compliant=False, risk_level=RiskLevel.MEDIUM,
            evidence="wuauserv service is not running.",
            recommendation="Aktifkan dan jalankan layanan Windows Update: Set-Service -Name wuauserv -StartupType Manual; Start-Service wuauserv",
            status=ControlStatus.FAIL,
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    last_success_raw, ts_outcome = _run_powershell(
        "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install' "
        "-Name LastSuccessTime -ErrorAction SilentlyContinue).LastSuccessTime"
    )
    if ts_outcome == _QueryOutcome.NOT_SET:
        # Windows 10/11 deprecated the Results\Install registry key; query WMI/CBS HotFix history instead
        last_success_raw, ts_outcome = _run_powershell(
            "((Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn).ToString('yyyy-MM-dd HH:mm:ss')"
        )

    if ts_outcome != _QueryOutcome.OK or not last_success_raw or not last_success_raw.strip():
        return _unknown_result(
            name, category, expected, ts_outcome,
            extra_evidence="wuauserv is running but update installation timestamp could not be determined.",
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    try:
        from datetime import datetime as _dt
        last_success = _dt.strptime(last_success_raw.strip()[:19], "%Y-%m-%d %H:%M:%S")
        days_stale = (_dt.now() - last_success).days
    except ValueError:
        return _unknown_result(
            name, category, expected, _QueryOutcome.NOT_SET,
            extra_evidence=f"LastSuccessTime timestamp unparsable: '{last_success_raw.strip()}'",
            data_source=src, verify_command=vcmd, explanation=expl,
        )

    compliant = days_stale <= max_days_stale
    return ControlCheckResult(
        control_name=name, category=category, expected_state=expected,
        observed_state=f"service=Running, last_install={days_stale} day(s) ago",
        compliant=compliant,
        risk_level=RiskLevel.INFO if compliant else RiskLevel.MEDIUM,
        evidence=f"wuauserv is running. Last successful update installation was {days_stale} day(s) ago ({last_success_raw.strip()}).",
        recommendation="" if compliant else f"Jalankan Windows Update untuk menginstal pembaruan tertunda (terakhir {days_stale} hari lalu, batas {max_days_stale} hari).",
        status=ControlStatus.PASS if compliant else ControlStatus.FAIL,
        data_source=src, verify_command=vcmd, explanation=expl,
    )


def check_wdigest_credential_caching(baseline: dict | None = None) -> ControlCheckResult:
    """UseLogonCredential=1 makes WDigest cache reversible plaintext-equivalent
    credentials in LSASS memory -- a well-known credential-dumping target."""
    value, outcome = _reg_dword(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    name, category, expected = "WDigest plaintext credential caching", "Credential Protection", "UseLogonCredential = 0 or not set"
    src = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential"
    vcmd = r'reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential'
    expl = "Mencegah penyimpanan kredensial plaintext-equivalent di memori LSASS agar tidak mudah dicuri alat seperti Mimikatz (MITRE T1003.001)."

    if outcome == _QueryOutcome.OK:
        compliant = value == 0
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected, observed_state=str(value),
            compliant=compliant, risk_level=RiskLevel.INFO if compliant else RiskLevel.HIGH,
            evidence=f"UseLogonCredential={value}",
            recommendation="" if compliant else r'Set UseLogonCredential=0 segera: reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential /t REG_DWORD /d 0 /f',
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    if outcome == _QueryOutcome.NOT_SET:
        return ControlCheckResult(
            control_name=name, category=category, expected_state=expected,
            observed_state="Not set (secure default on modern Windows)",
            compliant=True, risk_level=RiskLevel.INFO, evidence="UseLogonCredential key not present.",
            data_source=src, verify_command=vcmd, explanation=expl,
        )
    return _unknown_result(name, category, expected, outcome, data_source=src, verify_command=vcmd, explanation=expl)


ALL_CHECKS = [
    check_autorun_policy,
    check_removable_storage_write_policy,
    check_defender_realtime_protection,
    check_bitlocker_status,
    check_uac_enabled,
    check_smbv1_enabled,
    check_rdp_network_level_authentication,
    check_firewall_domain_profile,
    check_firewall_private_profile,
    check_firewall_public_profile,
    check_wdigest_credential_caching,
    check_windows_update_status,
]


def _run_single_check(check_fn, baseline: dict | None) -> ControlCheckResult:
    try:
        return check_fn(baseline)
    except Exception as exc:  # defensive: one check must never abort the rest
        log.error("Control check %s raised: %s", check_fn.__name__, exc)
        return ControlCheckResult(
            control_name=check_fn.__name__,
            category="Unknown",
            expected_state="n/a",
            observed_state="Error during check",
            compliant=None,
            risk_level=RiskLevel.INFO,
            evidence=str(exc),
            recommendation="Re-run with elevated privileges or investigate manually.",
        )


def run_all_checks(baseline: dict | None = None) -> list[ControlCheckResult]:
    """Runs every registered check concurrently. `baseline` optionally overrides
    any of the DEFAULT_BASELINE keys to match organizational policy; checks that
    don't take a baseline parameter simply ignore it. All checks remain
    strictly read-only."""
    with ThreadPoolExecutor(max_workers=min(6, len(ALL_CHECKS))) as pool:
        results = list(pool.map(lambda fn: _run_single_check(fn, baseline), ALL_CHECKS))
    log.info("Security control validation: %d check(s) completed.", len(results))
    return results
