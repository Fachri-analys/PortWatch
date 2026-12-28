"""Unit tests for PortWatch Pipeline Audit, Mathematical Formulations & Log Integrity.

Validates that all internal formulas, statistics, confusion matrix ratios,
and logging structures execute with mathematical rigor and strict precision.
"""
from __future__ import annotations

import pytest

from portwatch.pipeline_audit import PipelineAuditor


def test_kpm_formula_mathematical_precision():
    report = PipelineAuditor.audit_kpm_calculation(char_count=60, interval_ms=10.0)
    assert report.is_strictly_accurate is True
    assert report.delta_error < 0.2
    assert report.actual_output > 5000.0


def test_timing_variance_formula_accuracy():
    delays = [10.0, 11.5, 9.8, 10.2, 12.0, 9.5, 10.8]
    report = PipelineAuditor.audit_timing_variance(delays)
    assert report.is_strictly_accurate is True
    assert report.delta_error < 0.05


def test_confusion_matrix_ratios_precision():
    reports = PipelineAuditor.audit_confusion_matrix_metrics(tp=8, tn=10, fp=2, fn=1)
    for r in reports:
        assert r.is_strictly_accurate is True, f"Failed metric: {r.test_name}"
        assert r.delta_error == 0.0


def test_heuristic_spoof_score_strict_boundary():
    report = PipelineAuditor.audit_spoof_score_bounding()
    assert report.is_strictly_accurate is True
    assert report.actual_output == 1.0
