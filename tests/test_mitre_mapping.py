from portwatch import mitre_mapping as mm


def test_describe_known_technique():
    assert mm.describe("T1200") == "Hardware Additions"


def test_describe_unknown_technique():
    assert "Unknown technique" in mm.describe("T9999")


def test_is_known():
    assert mm.is_known("T1548.002") is True
    assert mm.is_known("T0000") is False


def test_suggest_for_context_hid():
    suggestions = mm.suggest_for_context("hid_assessment")
    assert "T1200" in suggestions


def test_suggest_for_unknown_context_empty():
    assert mm.suggest_for_context("not_a_real_context") == []
