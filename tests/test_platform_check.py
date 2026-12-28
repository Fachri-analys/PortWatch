from portwatch import platform_check


def test_check_system_never_raises():
    readiness = platform_check.check_system()
    assert readiness.python_version
    assert isinstance(readiness.warnings, list)


def test_non_windows_reports_warning():
    readiness = platform_check.check_system()
    if not readiness.is_windows:
        assert any("Non-Windows" in w for w in readiness.warnings)


def test_external_tool_check_does_not_raise():
    assert isinstance(platform_check.external_tool_available("definitely_not_a_real_tool_xyz"), bool)
