"""Event Investigation.

Purpose
-------
Query Windows Event Logs (System, Security, Application, or a custom log
name) for a bounded time range and/or specific Event IDs relevant to a USB/
device-focused investigation (e.g. 20001/20003 DeviceSetupManager, 400/403
PowerShell engine state, 4663/4656 object access if auditing is enabled),
and assemble a chronological timeline.

Prerequisites
-------------
Windows 10/11. Reading the Security log typically requires Administrator
or "Event Log Readers" group membership; System/Application logs are
generally readable by standard users.

Input
-----
log_name, optional event_ids filter, optional start/end datetime, optional
max_records cap (default 500) to bound memory/time.

Process
-------
Uses pywin32's win32evtlog to open the log and read backwards (newest
first), filtering by Event ID and time window as records are read, up to
max_records.

Output
------
EventQueryResult(events, accessible, error). This is a documented behavior
change from returning a bare list[EventRecord]: an empty list alone cannot
distinguish "queried successfully, nothing matched the filter/time window"
from "the query could not be performed at all" (access denied, log
missing, dependency unavailable), and collapsing those into the same empty
list misrepresents an access failure as a clean, empty result. Callers
that only need the records can still do `result.events`;
build_timeline(result.events) is unchanged. accessible is True whenever
the log was successfully opened and read (even if zero matching events
were found); it is False only when the query itself could not be
completed, with `error` holding a human-readable reason.

Error handling
--------------
Access-denied on a log (most often Security without elevation), an unknown
log name, or pywin32 being unavailable all set accessible=False with a
specific `error` message -- never silently returned as an empty-but-
successful result.
"""
from __future__ import annotations

import re
import sys
from datetime import datetime

from .logging_setup import get_logger
from .models import EventQueryResult, EventRecord

log = get_logger()

DEFAULT_MAX_RECORDS = 500

# Event IDs commonly relevant to a USB/device-focused investigation.
USB_RELEVANT_EVENT_IDS = {
    20001,  # DeviceSetupManager - device install succeeded
    20003,  # DeviceSetupManager - device install failed
    10000,  # UserPnp - device install
    10001,
    400,    # Microsoft-Windows-Kernel-PnP/Configuration - Device configured
    410,    # Microsoft-Windows-Kernel-PnP/Configuration - Device started
    420,    # Microsoft-Windows-Kernel-PnP/Configuration - Device deleted
    2003,   # DriverFrameworks-UserMode - UMDF driver host started
    2100,   # DriverFrameworks-UserMode - Pnp arrival
    2102,   # DriverFrameworks-UserMode - Pnp removal
    4656,   # Security - handle requested (needs object auditing enabled)
    4663,   # Security - object access attempt
    1006,   # Microsoft-Windows-Kernel-PnP
}

_WEVT_LEVEL_MAP = {
    "0": "LogAlways",
    "1": "Critical",
    "2": "Error",
    "3": "Warning",
    "4": "Information",
    "5": "Verbose",
}


def _build_wevtutil_xpath(
    event_ids: set[int] | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> str | None:
    clauses: list[str] = []
    if event_ids:
        id_expr = " or ".join(f"EventID={int(eid)}" for eid in sorted(event_ids))
        clauses.append(f"({id_expr})")
    if start is not None:
        clauses.append(f"TimeCreated[@SystemTime>='{start.strftime('%Y-%m-%dT%H:%M:%S.000Z')}']")
    if end is not None:
        clauses.append(f"TimeCreated[@SystemTime<='{end.strftime('%Y-%m-%dT%H:%M:%S.999Z')}']")
    if not clauses:
        return None
    return f"*[System[{' and '.join(clauses)}]]"


def _generate_mock_events(event_ids: set[int] | None) -> list[EventRecord]:
    now = datetime.now()
    sample = [
        EventRecord(20001, "System", "Microsoft-Windows-DeviceSetupManager", "Information",
                    now.isoformat(timespec="seconds"), "Device install succeeded (mock): USB\\VID_046D&PID_C52B"),
        EventRecord(10000, "System", "Microsoft-Windows-UserPnp", "Information",
                    now.isoformat(timespec="seconds"), "Device installation requested (mock)."),
    ]
    if event_ids:
        sample = [e for e in sample if e.event_id in event_ids]
    return sample


def _query_events_wevtutil(
    log_name: str,
    max_records: int,
    event_ids: set[int] | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> EventQueryResult:
    """Native Windows fallback query using wevtutil.exe when pywin32 is not installed."""
    import re
    import shutil
    import subprocess
    import xml.etree.ElementTree as ET

    if not re.fullmatch(r"[A-Za-z0-9 _/\-\.]+", log_name):
        return EventQueryResult(events=[], accessible=False, error=f"Invalid log channel name: '{log_name}'")

    wevtutil_bin = shutil.which("wevtutil") or "wevtutil.exe"
    try:
        # Query newest records first (/rd:true) in structured XML with optional XPath filter
        cmd = [wevtutil_bin, "qe", log_name, f"/c:{int(max_records)}", "/rd:true", "/f:xml"]
        xpath = _build_wevtutil_xpath(event_ids=event_ids, start=start, end=end)
        if xpath:
            cmd.append(f"/q:{xpath}")
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"wevtutil exited with code {proc.returncode}"
            return EventQueryResult(events=[], accessible=False, error=err)

        if not proc.stdout.strip():
            return EventQueryResult(events=[], accessible=True, error=None)

        # Strip invalid XML 1.0 control characters before parsing
        clean_xml = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", proc.stdout)
        xml_wrapped = f"<Events>{clean_xml}</Events>"
        root = ET.fromstring(xml_wrapped)
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

        records: list[EventRecord] = []
        for ev in root.findall("e:Event", ns):
            eid_el = ev.find(".//e:EventID", ns)
            try:
                eid = int(eid_el.text) if eid_el is not None and eid_el.text else 0
            except ValueError:
                eid = 0
            if event_ids and eid not in event_ids:
                continue

            time_el = ev.find(".//e:TimeCreated", ns)
            time_created = time_el.attrib.get("SystemTime", "") if time_el is not None else ""

            prov_el = ev.find(".//e:Provider", ns)
            provider = prov_el.attrib.get("Name", "") if prov_el is not None else ""

            level_el = ev.find(".//e:Level", ns)
            raw_lvl = level_el.text.strip() if level_el is not None and level_el.text else "4"
            level = _WEVT_LEVEL_MAP.get(raw_lvl, raw_lvl)

            comp_el = ev.find(".//e:Computer", ns)
            comp = comp_el.text.strip() if comp_el is not None and comp_el.text else ""

            parts: list[str] = []
            for d in ev.findall(".//e:EventData/e:Data", ns):
                if d.text and d.text.strip():
                    key = d.attrib.get("Name")
                    parts.append(f"{key}={d.text.strip()}" if key else d.text.strip())
            if not parts:
                for u in ev.findall(".//e:UserData//*", ns):
                    if u.text and u.text.strip():
                        tag = u.tag.split("}")[-1]
                        parts.append(f"{tag}={u.text.strip()}")
            message = "; ".join(parts) if parts else f"Event {eid} from {provider}"

            raw_xml = ET.tostring(ev, encoding="unicode")
            if len(raw_xml) > 2000:
                raw_xml = raw_xml[:2000] + "... [truncated]"

            records.append(
                EventRecord(
                    event_id=eid,
                    log_name=log_name,
                    source=provider,
                    level=level,
                    time_created=time_created,
                    message=message,
                    computer=comp,
                    raw_xml=raw_xml,
                )
            )

        return EventQueryResult(events=records, accessible=True, error=None)
    except ET.ParseError as exc:
        log.warning("XML parse failed for '%s': %s", log_name, exc)
        return EventQueryResult(events=[], accessible=False, error=f"Malformed XML in event stream for '{log_name}': {exc}")
    except subprocess.TimeoutExpired:
        log.warning("wevtutil query timed out for '%s'", log_name)
        return EventQueryResult(events=[], accessible=False, error=f"Query timed out after 15s for '{log_name}' (try narrower max_records or filter).")
    except Exception as exc:
        log.warning("wevtutil fallback query failed for '%s': %s", log_name, exc)
        return EventQueryResult(events=[], accessible=False, error=f"wevtutil fallback failed: {exc}")


def query_events(
    log_name: str = "System",
    event_ids: set[int] | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    *,
    use_mock: bool = False,
) -> EventQueryResult:
    if use_mock or sys.platform != "win32":
        if not use_mock:
            log.warning("Non-Windows platform: returning mock event data for '%s'.", log_name)
        return EventQueryResult(
            events=_generate_mock_events(event_ids),
            accessible=use_mock,  # mock-by-request is a successful mock query; mock-by-fallback is not a real Windows query
            error=None if use_mock else "Non-Windows platform: Event Log API is unavailable, mock data returned instead.",
        )

    try:
        import win32evtlog  # type: ignore
        import win32evtlogutil  # type: ignore
    except ImportError:
        log.info("pywin32 not available; utilizing Windows native wevtutil.exe fallback for '%s'.", log_name)
        return _query_events_wevtutil(log_name, max_records=max_records, event_ids=event_ids, start=start, end=end)

    try:
        handle = win32evtlog.OpenEventLog(None, log_name)
    except Exception as exc:
        msg = f"Cannot open event log '{log_name}' (likely access denied or log does not exist): {exc}"
        log.warning(msg)
        return EventQueryResult(events=[], accessible=False, error=msg)

    records: list[EventRecord] = []
    query_error: str | None = None
    try:
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        while len(records) < max_records:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            if not events:
                break
            stop = False
            for ev in events:
                ts = datetime.fromtimestamp(int(ev.TimeGenerated.timestamp()))
                if start and ts < start:
                    stop = True
                    break
                if end and ts > end:
                    continue
                eid = ev.EventID & 0xFFFF
                if event_ids and eid not in event_ids:
                    continue
                try:
                    message = win32evtlogutil.SafeFormatMessage(ev, log_name)
                except Exception:
                    message = "(message unavailable)"
                records.append(
                    EventRecord(
                        event_id=eid,
                        log_name=log_name,
                        source=ev.SourceName,
                        level=str(ev.EventType),
                        time_created=ts.isoformat(timespec="seconds"),
                        message=message.strip() if message else "",
                        computer=ev.ComputerName,
                    )
                )
                if len(records) >= max_records:
                    break
            if stop:
                break
    except Exception as exc:
        # The log opened successfully but reading failed partway through --
        # still surfaced as an access/error condition, not a clean empty
        # result, even though some records may have been collected already.
        query_error = f"Error reading event log '{log_name}' after {len(records)} record(s): {exc}"
        log.error(query_error)
    finally:
        win32evtlog.CloseEventLog(handle)

    log.info("Event investigation: %d record(s) read from '%s'.", len(records), log_name)
    return EventQueryResult(events=records, accessible=query_error is None, error=query_error)


_USB_INSTANCE_PREFIXES = ("USB\\", "HID\\", "USBSTOR\\", "USBPRINT\\", "BTH\\", "BTHENUM\\")
_NON_USB_INSTANCE_PREFIXES = ("SWD\\", "ROOT\\", "PCI\\", "ACPI\\", "DISPLAY\\", "HDAUDIO\\", "STORAGE\\", "UMB\\", "HTREE\\")
_INSTANCE_ID_FIELD_RE = re.compile(r"(?:DeviceInstanceId|InstanceId|DeviceInstance)\s*=\s*([^\s;,]+)", re.IGNORECASE)


def is_usb_related_event(ev: EventRecord) -> bool:
    """Return True if an EventRecord references a USB/HID device (excludes virtual/PCI/SWD PnP noise)."""
    msg = ev.message or ""
    match = _INSTANCE_ID_FIELD_RE.search(msg)
    if match:
        inst = match.group(1).upper()
        if inst.startswith(_USB_INSTANCE_PREFIXES) or "VID_" in inst:
            return True
        if inst.startswith(_NON_USB_INSTANCE_PREFIXES):
            return False
    low = msg.lower()
    if any(tok in low for tok in ("usb\\", "hid\\", "usbstor", "vid_", "usb ")):
        return True
    return ev.event_id in USB_RELEVANT_EVENT_IDS


def build_timeline(events: list[EventRecord]) -> list[EventRecord]:
    """Sort newest-first for display; stable so equal timestamps keep read order."""
    return sorted(events, key=lambda e: e.time_created, reverse=True)
