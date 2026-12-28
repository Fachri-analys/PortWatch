"""Detection Evaluation.

Purpose
-------
Turn a set of DetectionScenario records (expected vs actual detection,
produced by attack_simulation + analyst/SIEM review) into standard
classifier-style metrics: true positive, true negative, false positive,
false negative, precision, recall, accuracy, F1.

Prerequisites
-------------
None beyond having scenario data; this module is pure computation.

Input
-----
list[DetectionScenario]

Process
-------
Only scenarios with verification_status != PENDING contribute to the
confusion matrix. A scenario's actual_detection flag is meaningless until
an analyst/SIEM review has confirmed it (attack_simulation.record_actual_
detection sets verification_status accordingly) -- counting a PENDING
scenario's default actual_detection=False as a confirmed "not detected"
result would silently fabricate a detection outcome that was never
verified. Excluded scenarios are counted separately (excluded_pending) so
the exclusion is visible rather than silently shrinking the sample.

For each VERIFIED scenario, classify against the 2x2 confusion matrix:
  expected_detection=True,  actual_detection=True   -> TP
  expected_detection=True,  actual_detection=False  -> FN
  expected_detection=False, actual_detection=True   -> FP
  expected_detection=False, actual_detection=False  -> TN
Aggregate into DetectionMetrics.

Output
------
DetectionMetrics

Limitations
-----------
These metrics describe only the scenarios actually run and verified in
this engagement -- a small or non-representative scenario set does not
generalize to an overall claim about detection effectiveness. Callers
(report.py) must state this explicitly wherever metrics are shown, and
must show the pending/excluded count alongside any computed metric.

Error handling
--------------
Empty or all-pending scenario list returns a DetectionMetrics of all
zeros; precision/recall/accuracy/F1 properties return None rather than
raising ZeroDivisionError.
"""
from __future__ import annotations

from .logging_setup import get_logger
from .models import DetectionMetrics, DetectionScenario, VerificationStatus

log = get_logger()


def evaluate(scenarios: list[DetectionScenario]) -> DetectionMetrics:
    tp = tn = fp = fn = 0
    excluded_pending = 0

    for s in scenarios:
        if s.verification_status == VerificationStatus.PENDING:
            excluded_pending += 1
            continue

        if s.expected_detection and s.actual_detection:
            tp += 1
        elif s.expected_detection and not s.actual_detection:
            fn += 1
        elif not s.expected_detection and s.actual_detection:
            fp += 1
        else:
            tn += 1

    metrics = DetectionMetrics(
        true_positive=tp, true_negative=tn, false_positive=fp, false_negative=fn,
        excluded_pending=excluded_pending,
    )
    log.info(
        "Detection evaluation: TP=%d TN=%d FP=%d FN=%d (excluded_pending=%d) precision=%s recall=%s",
        tp, tn, fp, fn, excluded_pending, metrics.precision, metrics.recall,
    )
    return metrics
