from portwatch import security_control_validation as scv


def test_checks_never_raise_on_non_windows():
    results = scv.run_all_checks()
    assert len(results) == len(scv.ALL_CHECKS)
    for r in results:
        assert r.control_name
        assert r.risk_level is not None


def test_autorun_policy_unknown_when_unreachable():
    # Off-Windows, the registry cannot be queried at all -> must be Unknown
    # (None), NEVER auto-treated as a confirmed policy violation (False).
    result = scv.check_autorun_policy()
    assert result.control_name == "Autorun/Autoplay restriction"
    assert result.compliant is None
    assert result.status_label == "Unknown"


def test_powershell_helper_returns_outcome_tuple_off_windows(monkeypatch):
    monkeypatch.setattr(scv.sys, "platform", "linux")
    value, outcome = scv._run_powershell("echo hello")
    assert value is None
    assert outcome == scv._QueryOutcome.UNAVAILABLE


def test_registry_helper_returns_outcome_tuple_off_windows(monkeypatch):
    monkeypatch.setattr(scv.sys, "platform", "linux")
    value, outcome = scv._reg_dword(r"HKLM\SOFTWARE\Does\Not\Matter", "X")
    assert value is None
    assert outcome == scv._QueryOutcome.UNAVAILABLE


def test_twelve_checks_registered():
    assert len(scv.ALL_CHECKS) == 12


def test_uac_check_unknown_off_windows(monkeypatch):
    monkeypatch.setattr(scv.sys, "platform", "linux")
    result = scv.check_uac_enabled()
    assert result.control_name == "User Account Control (UAC)"
    assert result.compliant is None


def test_three_firewall_profile_checks_exist_and_are_distinct(monkeypatch):
    monkeypatch.setattr(scv.sys, "platform", "linux")
    domain = scv.check_firewall_domain_profile()
    private = scv.check_firewall_private_profile()
    public = scv.check_firewall_public_profile()
    names = {domain.control_name, private.control_name, public.control_name}
    assert len(names) == 3
    assert "Domain" in domain.control_name
    assert "Private" in private.control_name
    assert "Public" in public.control_name
    # All unreachable off-Windows -> Unknown, never auto-flagged non-compliant
    assert domain.compliant is None
    assert private.compliant is None
    assert public.compliant is None


def test_wdigest_unknown_off_windows_not_assumed_compliant(monkeypatch):
    # Off-Windows this is UNAVAILABLE (can't query at all), which must stay
    # Unknown -- distinct from NOT_SET (key queried and confirmed absent),
    # which legitimately IS compliant. Conflating the two would let a
    # platform where we can't check at all masquerade as "secure default."
    monkeypatch.setattr(scv.sys, "platform", "linux")
    result = scv.check_wdigest_credential_caching()
    assert result.compliant is None


def test_status_label_tri_state():
    from portwatch.models import ControlCheckResult, RiskLevel
    compliant = ControlCheckResult("c", "cat", "exp", "obs", True, RiskLevel.INFO)
    non_compliant = ControlCheckResult("c", "cat", "exp", "obs", False, RiskLevel.HIGH)
    unknown = ControlCheckResult("c", "cat", "exp", "obs", None, RiskLevel.INFO)
    assert compliant.status_label == "Compliant"
    assert non_compliant.status_label == "Non-compliant"
    assert unknown.status_label == "Unknown"


def test_query_outcome_not_set_vs_unavailable_are_distinct():
    # Regression: NOT_SET ("queried fine, key absent") and UNAVAILABLE
    # ("couldn't query at all") must never be collapsed into one outcome,
    # since several checks treat them very differently (e.g. wdigest).
    assert scv._QueryOutcome.NOT_SET != scv._QueryOutcome.UNAVAILABLE
    assert scv._QueryOutcome.ACCESS_DENIED != scv._QueryOutcome.UNAVAILABLE


def test_removable_storage_not_required_by_default_is_compliant_when_unset(monkeypatch):
    # Simulate "queried successfully, key absent" to exercise the branch
    # that is unreachable off-Windows via the real registry path.
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (None, scv._QueryOutcome.NOT_SET))
    result = scv.check_removable_storage_write_policy()
    assert result.compliant is True
    assert "no policy requires it" in result.observed_state.lower()


def test_removable_storage_required_by_policy_flags_non_compliant_when_unset(monkeypatch):
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (None, scv._QueryOutcome.NOT_SET))
    result = scv.check_removable_storage_write_policy(baseline={"require_removable_storage_write_block": True})
    assert result.compliant is False


def test_custom_baseline_overrides_autorun_expected_value(monkeypatch):
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (0x95, scv._QueryOutcome.OK))
    result = scv.check_autorun_policy(baseline={"autorun_nodrivetype": 0x95})
    assert result.compliant is True


def test_access_denied_is_unknown_not_non_compliant(monkeypatch):
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (None, scv._QueryOutcome.ACCESS_DENIED))
    result = scv.check_uac_enabled()
    assert result.compliant is None
    assert "access denied" in result.observed_state.lower()


def test_firewall_prefers_powershell_over_registry_fallback(monkeypatch):
    monkeypatch.setattr(scv, "_run_powershell", lambda cmd: ("True", scv._QueryOutcome.OK))
    result = scv.check_firewall_domain_profile()
    assert result.compliant is True
    assert "Get-NetFirewallProfile" in result.evidence


def test_firewall_falls_back_to_registry_when_powershell_unavailable(monkeypatch):
    monkeypatch.setattr(scv, "_run_powershell", lambda cmd: (None, scv._QueryOutcome.UNAVAILABLE))
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (1, scv._QueryOutcome.OK))
    result = scv.check_firewall_private_profile()
    assert result.compliant is True
    assert "Registry fallback" in result.evidence


# --- Windows Update check ----------------------------------------------------

def test_windows_update_unknown_off_windows(monkeypatch):
    monkeypatch.setattr(scv.sys, "platform", "linux")
    result = scv.check_windows_update_status()
    assert result.control_name == "Windows Update"
    assert result.compliant is None
    assert result.status.value == "UNKNOWN"


def test_windows_update_service_not_running_fails(monkeypatch):
    def fake_ps(cmd):
        if "Get-Service" in cmd:
            return "Stopped", scv._QueryOutcome.OK
        return None, scv._QueryOutcome.OK
    monkeypatch.setattr(scv, "_run_powershell", fake_ps)
    result = scv.check_windows_update_status()
    assert result.compliant is False
    assert result.status.value == "FAIL"


def test_windows_update_running_and_recent_passes(monkeypatch):
    from datetime import datetime, timedelta
    recent = (datetime.now() - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_ps(cmd):
        if "Get-Service" in cmd:
            return "Running", scv._QueryOutcome.OK
        return recent, scv._QueryOutcome.OK
    monkeypatch.setattr(scv, "_run_powershell", fake_ps)
    result = scv.check_windows_update_status()
    assert result.compliant is True
    assert result.status.value == "PASS"


def test_windows_update_running_but_stale_fails(monkeypatch):
    from datetime import datetime, timedelta
    stale = (datetime.now() - timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_ps(cmd):
        if "Get-Service" in cmd:
            return "Running", scv._QueryOutcome.OK
        return stale, scv._QueryOutcome.OK
    monkeypatch.setattr(scv, "_run_powershell", fake_ps)
    result = scv.check_windows_update_status()
    assert result.compliant is False
    assert "90" in result.evidence or "day" in result.evidence.lower()


def test_windows_update_custom_staleness_baseline(monkeypatch):
    from datetime import datetime, timedelta
    moderately_stale = (datetime.now() - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_ps(cmd):
        if "Get-Service" in cmd:
            return "Running", scv._QueryOutcome.OK
        return moderately_stale, scv._QueryOutcome.OK
    monkeypatch.setattr(scv, "_run_powershell", fake_ps)
    # default threshold (35 days) -> compliant
    assert scv.check_windows_update_status().compliant is True
    # tightened threshold (5 days) -> non-compliant
    result = scv.check_windows_update_status(baseline={"windows_update_max_days_stale": 5})
    assert result.compliant is False


def test_windows_update_running_but_unparsable_timestamp_is_unknown(monkeypatch):
    def fake_ps(cmd):
        if "Get-Service" in cmd:
            return "Running", scv._QueryOutcome.OK
        return "not-a-date", scv._QueryOutcome.OK
    monkeypatch.setattr(scv, "_run_powershell", fake_ps)
    result = scv.check_windows_update_status()
    assert result.compliant is None
    assert result.status.value == "UNKNOWN"


# --- Four-state ControlStatus: PASS/FAIL/UNKNOWN/NOT_APPLICABLE ------------

def test_control_status_auto_derived_from_compliant_when_not_set():
    from portwatch.models import ControlCheckResult, ControlStatus, RiskLevel
    passed = ControlCheckResult("c", "cat", "exp", "obs", True, RiskLevel.INFO)
    failed = ControlCheckResult("c", "cat", "exp", "obs", False, RiskLevel.HIGH)
    unknown = ControlCheckResult("c", "cat", "exp", "obs", None, RiskLevel.INFO)
    assert passed.status == ControlStatus.PASS
    assert failed.status == ControlStatus.FAIL
    assert unknown.status == ControlStatus.UNKNOWN


def test_rdp_nla_not_applicable_when_rdp_unconfigured(monkeypatch):
    from portwatch.models import ControlStatus
    monkeypatch.setattr(scv, "_reg_dword", lambda *a, **k: (None, scv._QueryOutcome.NOT_SET))
    result = scv.check_rdp_network_level_authentication()
    assert result.status == ControlStatus.NOT_APPLICABLE
    assert result.status_label == "Not Applicable"
    assert result.compliant is None  # still None for backward-compat tri-state consumers


def test_not_applicable_distinct_from_unknown_status_label():
    from portwatch.models import ControlCheckResult, ControlStatus, RiskLevel
    unknown = ControlCheckResult("c", "cat", "exp", "obs", None, RiskLevel.INFO, status=ControlStatus.UNKNOWN)
    na = ControlCheckResult("c", "cat", "exp", "obs", None, RiskLevel.INFO, status=ControlStatus.NOT_APPLICABLE)
    assert unknown.status_label == "Unknown"
    assert na.status_label == "Not Applicable"
    assert unknown.status_label != na.status_label


def test_run_all_checks_wraps_exceptions_as_unknown(monkeypatch):
    def boom(baseline=None):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(scv, "ALL_CHECKS", [boom])
    results = scv.run_all_checks()
    assert len(results) == 1
    assert results[0].compliant is None
