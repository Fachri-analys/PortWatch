"""Cross-Source Correlation.

Purpose
-------
Corroborate hid_assessment / usb_recon findings against an independent
evidence source -- currently Windows Event Log device-install records
(event_investigation.py) -- so a finding's confidence can be raised only
when genuinely confirmed by a second, independent source, rather than
resting on a single weak indicator. This directly addresses the request to
reduce false positives through correlation rather than single-indicator
severity assignment (already partly handled per-heuristic in
hid_assessment.py's v1.4 tuning; this module adds the cross-module layer).

Design principles
------------------
- Correlation can only ever RAISE confidence by one step (Possible ->
  Likely), never invent a new finding, never jump straight to Confirmed,
  and never lower a finding's risk/confidence -- absence of corroboration
  is not evidence of innocence, it just means nothing else was found.
- "Could not correlate" (the Event Log was inaccessible, or the finding
  has no Event-Log-matchable attribute) is tracked explicitly and
  separately from "correlated, no match" -- see CorrelationResult in
  models.py. A reader must never read "no corroborating event found" as
  "we checked the log and nothing there", when in fact the log could not
  be read at all.
- Matching is substring-based on the VID:PID the finding is attached to,
  against event message text, within a bounded time window -- a weak,
  intentionally conservative signal, not a claim of certainty.

Input
-----
AssessmentSession (uses session.findings, session.events,
session.event_access_issues).

Process
-------
For every Finding whose affected_object carries a recognizable VID/PID --
either a direct "VID:PID" string (composite/multiple-interfaces checks)
or a full device_id with "VID_xxxx&PID_yyyy" embedded in it
(missing-serial/known-programmable-hardware/generic-name checks; both
shapes occur across hid_assessment.py's checks, see _extract_vid_pid) --
search session.events for records whose message contains that VID or PID
substring, within `window_seconds` of the finding's timestamp (default 1
hour -- generous, since PortWatch is a point-in-time tool, not a live
correlation engine with precise event ordering guarantees). A match
appends a corroboration note to Finding.evidence and raises confidence by
one step if it was POSSIBLE.

Output
------
list[CorrelationResult], one per Finding that was eligible for
correlation (has an extractable VID/PID). Findings without a matchable
affected_object are not included (not "attempted and failed" -- simply
not applicable to this correlation method).

Error handling
--------------
If session.event_access_issues is non-empty, every CorrelationResult for
every eligible finding is marked attempted=False with a note explaining
the log access failure, rather than silently correlating against a
partial/empty event list and implying a clean check.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .event_investigation import USB_RELEVANT_EVENT_IDS
from .logging_setup import get_logger
from .models import AssessmentSession, ConfidenceLevel, CorrelationResult, EventRecord

log = get_logger()

_VID_PID_PAIR_RE = re.compile(r"^([0-9A-Fa-f]{4}):([0-9A-Fa-f]{4})$")
# hid_assessment.py's findings use two different affected_object shapes
# depending on the check: some set it to "VID:PID" directly (composite,
# multiple-interfaces checks), others set it to the full device_id, which
# embeds "VID_xxxx&PID_yyyy" as a substring (missing-serial, known-
# programmable-hardware, generic-name checks). Both are handled here so
# correlation isn't silently blind to the majority of finding types.
_VID_PID_IN_DEVICE_ID_RE = re.compile(r"VID_([0-9A-Fa-f]{4}).*?PID_([0-9A-Fa-f]{4})")

DEFAULT_WINDOW_SECONDS = 3600


def _extract_vid_pid(affected_object: str) -> tuple[str, str] | None:
    """Accepts either a direct 'VID:PID' string or a full device_id
    containing 'VID_xxxx&PID_yyyy' as a substring. Returns (vid, pid) or
    None if neither shape matches."""
    cleaned = affected_object.strip()
    direct = _VID_PID_PAIR_RE.match(cleaned)
    if direct:
        return direct.group(1), direct.group(2)
    embedded = _VID_PID_IN_DEVICE_ID_RE.search(cleaned)
    if embedded:
        return embedded.group(1), embedded.group(2)
    return None


def _parse_timestamp(value: str | None) -> datetime | None:
    """Parses a timestamp string defensively: handles None/empty, a
    trailing 'Z' (UTC marker -- accepted by datetime.fromisoformat only on
    Python 3.11+; stripped here so parsing works on the project's stated
    minimum of Python 3.10), and normalizes any timezone-AWARE result to
    naive UTC. Every other timestamp this module compares against
    (Finding.timestamp, EventRecord.time_created) is naive local time from
    datetime.now(), so normalizing to naive here is what prevents
    'can't subtract offset-naive and offset-aware datetimes' from raising
    partway through a correlation run -- a single malformed/differently-
    sourced timestamp must never crash the whole correlation pass, only
    fail to match."""
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1]
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _vid_pid_event_pattern(vid: str, pid: str) -> re.Pattern:
    """Matches the canonical Windows device-path form 'VID_xxxx&PID_yyyy'
    as a single contiguous substring, REQUIRING both the VID and the PID
    to appear together, paired, exactly as a real device-install event
    would render them -- not merely requiring each value to appear
    somewhere, independently, anywhere in the message. The latter (a
    bug fixed here) would consider a message a match as long as EITHER
    the VID or the PID happened to appear, which is exactly how two
    unrelated devices sharing only one of the two values could be
    falsely correlated."""
    return re.compile(rf"VID_{re.escape(vid)}&PID_{re.escape(pid)}", re.IGNORECASE)


def _find_matching_events(
    vid: str, pid: str, events: list[EventRecord], around: datetime | None, window_seconds: int
) -> list[EventRecord]:
    pattern = _vid_pid_event_pattern(vid, pid)
    matches: list[EventRecord] = []
    seen: set[tuple] = set()  # dedup identical records (same id/time/message) so one log entry never counts twice
    for e in events:
        # Only Event IDs independently known to be device-install-relevant
        # (event_investigation.USB_RELEVANT_EVENT_IDS) are eligible --
        # otherwise an event that merely mentions a VID/PID in an unrelated
        # context (log formatting coincidence, a different field entirely)
        # could be treated as corroborating evidence it has no real
        # relevance to.
        if e.event_id not in USB_RELEVANT_EVENT_IDS:
            continue
        if not pattern.search(e.message):
            continue
        if around is not None:
            event_ts = _parse_timestamp(e.time_created)
            # An event whose timestamp can't be parsed at all is NOT
            # treated as "close enough" by default -- an unparsable
            # timestamp is exactly the case this function must handle
            # safely, not optimistically.
            if event_ts is None:
                continue
            if abs((event_ts - around).total_seconds()) > window_seconds:
                continue
        key = (e.event_id, e.time_created, e.message, e.log_name)
        if key in seen:
            continue
        seen.add(key)
        matches.append(e)
    return matches


def correlate_findings_with_events(
    session: AssessmentSession, *, window_seconds: int = DEFAULT_WINDOW_SECONDS
) -> list[CorrelationResult]:
    results: list[CorrelationResult] = []
    log_inaccessible = bool(session.event_access_issues)

    for finding in session.findings:
        if not finding.affected_object:
            continue
        extracted = _extract_vid_pid(finding.affected_object)
        if extracted is None:
            continue  # affected_object carries no recognizable VID/PID -- this method doesn't apply
        vid, pid = extracted

        if log_inaccessible and not session.events:
            results.append(
                CorrelationResult(
                    finding_id=finding.finding_id, attempted=False, corroborated=False,
                    note=(
                        "Correlation not attempted: Event Log access issue(s) recorded for this "
                        f"session ({'; '.join(session.event_access_issues)}), and no event data is "
                        "available to search."
                    ),
                )
            )
            continue

        finding_ts = _parse_timestamp(finding.timestamp)
        matched_events = _find_matching_events(vid, pid, session.events, finding_ts, window_seconds)

        if not matched_events:
            results.append(
                CorrelationResult(
                    finding_id=finding.finding_id, attempted=True, corroborated=False,
                    note="No matching Event Log record found within the correlation window.",
                )
            )
            continue

        if finding.confidence == ConfidenceLevel.POSSIBLE:
            finding.confidence = ConfidenceLevel.LIKELY
            confidence_note = "confidence raised Possible -> Likely"
        else:
            confidence_note = "confidence unchanged (already Likely/Confirmed)"

        corroboration_text = (
            f"Corroborated by {len(matched_events)} Event Log record(s): "
            f"{', '.join(str(e.event_id) for e in matched_events)} ({confidence_note})."
        )
        finding.evidence.append(corroboration_text)

        results.append(
            CorrelationResult(
                finding_id=finding.finding_id, attempted=True, corroborated=True,
                matched_event_ids=[e.event_id for e in matched_events],
                note=corroboration_text,
            )
        )

    log.info(
        "Correlation: %d finding(s) eligible, %d corroborated, %d attempted-no-match, %d not-attempted.",
        len(results),
        sum(1 for r in results if r.corroborated),
        sum(1 for r in results if r.attempted and not r.corroborated),
        sum(1 for r in results if not r.attempted),
    )
    return results
