from datetime import datetime, timedelta, timezone

from portwatch import correlation
from portwatch.models import (
    AssessmentSession, ConfidenceLevel, EventRecord, Finding, RiskLevel,
)


def _finding(affected_object="046D:C52B", confidence=ConfidenceLevel.POSSIBLE, ts=None):
    f = Finding(
        module="hid_assessment", title="t", description="d", risk_level=RiskLevel.LOW,
        confidence=confidence, affected_object=affected_object,
    )
    if ts:
        f.timestamp = ts
    return f


def _event(event_id, message, ts=None):
    return EventRecord(
        event_id=event_id, log_name="System", source="src", level="Information",
        time_created=ts or datetime.now().isoformat(timespec="seconds"), message=message,
    )


def test_device_id_shaped_affected_object_is_extracted_and_matched():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="USB\\VID_2341&PID_8036\\ARD0001", ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Device install succeeded: USB\\VID_2341&PID_8036", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert len(results) == 1
    assert results[0].corroborated is True
    assert finding.confidence == ConfidenceLevel.LIKELY


def test_finding_without_any_vid_pid_skipped():
    session = AssessmentSession()
    session.findings = [_finding(affected_object="not-a-device-identifier-at-all")]
    results = correlation.correlate_findings_with_events(session)
    assert results == []


def test_extract_vid_pid_direct_form():
    assert correlation._extract_vid_pid("046D:C52B") == ("046D", "C52B")


def test_extract_vid_pid_from_device_id_form():
    assert correlation._extract_vid_pid("USB\\VID_2341&PID_8036\\ARD0001") == ("2341", "8036")


def test_extract_vid_pid_no_match_returns_none():
    assert correlation._extract_vid_pid("no vid or pid here") is None


def test_finding_with_no_affected_object_skipped():
    session = AssessmentSession()
    f = _finding()
    f.affected_object = None
    session.findings = [f]
    results = correlation.correlate_findings_with_events(session)
    assert results == []


def test_corroborated_match_raises_confidence():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Device install succeeded: USB\\VID_046D&PID_C52B", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert len(results) == 1
    assert results[0].attempted is True
    assert results[0].corroborated is True
    assert results[0].matched_event_ids == [20001]
    assert finding.confidence == ConfidenceLevel.LIKELY
    assert any("Corroborated" in e for e in finding.evidence)


def test_no_match_attempted_but_not_corroborated():
    session = AssessmentSession()
    session.findings = [_finding()]
    session.events = [_event(20001, "unrelated event about something else")]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].attempted is True
    assert results[0].corroborated is False


def test_already_likely_confidence_not_downgraded_or_changed_on_match():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(confidence=ConfidenceLevel.LIKELY, ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now)]
    correlation.correlate_findings_with_events(session)
    assert finding.confidence == ConfidenceLevel.LIKELY  # unchanged, not downgraded


def test_log_inaccessible_and_no_events_marks_not_attempted():
    session = AssessmentSession()
    session.findings = [_finding()]
    session.events = []
    session.event_access_issues = ["Cannot open event log 'System' (access denied)."]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].attempted is False
    assert "not attempted" in results[0].note.lower()
    assert "access denied" in results[0].note.lower()


def test_log_inaccessible_but_some_events_still_present_does_attempt():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now)]
    session.event_access_issues = ["Cannot open event log 'Security' (access denied)."]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].attempted is True
    assert results[0].corroborated is True


def test_outside_time_window_not_matched():
    old_ts = (datetime.now() - timedelta(hours=5)).isoformat(timespec="seconds")
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts=old_ts)]
    results = correlation.correlate_findings_with_events(session, window_seconds=3600)
    assert results[0].corroborated is False


def test_corroboration_never_lowers_risk_or_adds_findings():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(ts=now)
    original_risk = finding.risk_level
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now)]
    correlation.correlate_findings_with_events(session)
    assert finding.risk_level == original_risk
    assert len(session.findings) == 1


# --- Regression: VID/PID OR-matching bug (fixed) ----------------------------

def test_vid_alone_without_matching_pid_does_not_corroborate():
    # Regression: the original matching logic treated a message a match if
    # EITHER the VID or the PID appeared, independently. A message
    # mentioning this finding's VID but paired with a DIFFERENT device's
    # PID must NOT corroborate.
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    # Same VID (046D) but a completely different PID (9999) -- a different
    # physical device that happens to share a vendor.
    session.events = [_event(20001, "Device install: USB\\VID_046D&PID_9999", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is False
    assert finding.confidence == ConfidenceLevel.POSSIBLE  # unchanged


def test_pid_alone_without_matching_vid_does_not_corroborate():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    # Same PID (C52B) but a different vendor (0951) -- PIDs are reused
    # across unrelated vendors; this must not corroborate.
    session.events = [_event(20001, "Device install: USB\\VID_0951&PID_C52B", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is False


def test_vid_and_pid_present_but_not_paired_does_not_corroborate():
    # Both values appear in the message, but not as the canonical paired
    # "VID_xxxx&PID_yyyy" form -- e.g. referring to two different devices
    # in the same log line. Must not corroborate.
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    session.events = [_event(
        20001,
        "Two devices present: USB\\VID_046D&PID_1111 and USB\\VID_9999&PID_C52B",
        ts=now,
    )]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is False


def test_genuinely_paired_vid_pid_does_corroborate():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Device install: USB\\VID_046D&PID_C52B\\5&326c0ca&0&1", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is True


# --- Regression: Event ID relevance filtering (added) -----------------------

def test_irrelevant_event_id_does_not_corroborate_even_with_matching_text():
    # Regression: an event mentioning the right VID/PID but logged under an
    # Event ID unrelated to device install/PnP (e.g. a generic application
    # log, ID 1000) must not be treated as corroborating evidence.
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    session.events = [_event(1000, "Unrelated application log mentioning USB\\VID_046D&PID_C52B", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is False


def test_all_usb_relevant_event_ids_accepted():
    from portwatch.event_investigation import USB_RELEVANT_EVENT_IDS
    now = datetime.now().isoformat(timespec="seconds")
    for eid in USB_RELEVANT_EVENT_IDS:
        session = AssessmentSession()
        finding = _finding(affected_object="046D:C52B", ts=now)
        session.findings = [finding]
        session.events = [_event(eid, "Install: USB\\VID_046D&PID_C52B", ts=now)]
        results = correlation.correlate_findings_with_events(session)
        assert results[0].corroborated is True, f"Event ID {eid} should be accepted"


# --- Regression: timezone-aware vs naive timestamps never crash -------------

def test_timezone_aware_event_timestamp_does_not_crash():
    now_naive = datetime.now()
    now_aware_iso = now_naive.replace(tzinfo=timezone.utc).isoformat()
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now_naive.isoformat(timespec="seconds"))
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now_aware_iso)]
    # Must not raise TypeError (naive vs aware subtraction)
    results = correlation.correlate_findings_with_events(session)
    assert len(results) == 1


def test_z_suffix_timestamp_parses_on_any_supported_python_version():
    # 'Z' suffix (UTC marker) is only natively accepted by
    # datetime.fromisoformat on Python 3.11+; the project's stated minimum
    # is 3.10, so this must be handled explicitly rather than relying on
    # the stdlib version-dependent behavior.
    assert correlation._parse_timestamp("2026-01-01T12:00:00Z") is not None
    assert correlation._parse_timestamp("2026-01-01T12:00:00Z").tzinfo is None


def test_parse_timestamp_handles_empty_and_none():
    assert correlation._parse_timestamp("") is None
    assert correlation._parse_timestamp(None) is None
    assert correlation._parse_timestamp("   ") is None


def test_parse_timestamp_handles_malformed_string():
    assert correlation._parse_timestamp("not-a-timestamp") is None
    assert correlation._parse_timestamp("2026-13-45T99:99:99") is None


def test_unparsable_event_timestamp_excluded_from_time_windowed_match():
    # An event with a corrupted/unparsable timestamp must not be treated as
    # "close enough" by default when a time window is being enforced --
    # unknown time is weaker evidence, not neutral evidence.
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    session.events = [_event(20001, "Install: USB\\VID_046D&PID_C52B", ts="not-a-valid-timestamp")]
    results = correlation.correlate_findings_with_events(session)
    assert results[0].corroborated is False


# --- Regression: duplicate event records deduplicated -----------------------

def test_duplicate_event_records_deduplicated():
    now = datetime.now().isoformat(timespec="seconds")
    session = AssessmentSession()
    finding = _finding(affected_object="046D:C52B", ts=now)
    session.findings = [finding]
    duplicate_event = _event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now)
    # The exact same record appearing twice (e.g. collected by two
    # overlapping queries) must only count once.
    session.events = [duplicate_event, _event(20001, "Install: USB\\VID_046D&PID_C52B", ts=now)]
    results = correlation.correlate_findings_with_events(session)
    assert len(results[0].matched_event_ids) == 1
