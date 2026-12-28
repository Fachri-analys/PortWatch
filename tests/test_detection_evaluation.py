from portwatch import detection_evaluation
from portwatch.models import DetectionScenario, VerificationStatus


def _scenario(expected, actual, status=None):
    if status is None:
        status = VerificationStatus.VERIFIED_DETECTED if actual else VerificationStatus.VERIFIED_NOT_DETECTED
    return DetectionScenario(
        name="s", description="d", expected_detection=expected,
        actual_detection=actual, verification_status=status,
    )


def test_empty_scenarios_gives_zero_metrics():
    m = detection_evaluation.evaluate([])
    assert (m.true_positive, m.true_negative, m.false_positive, m.false_negative) == (0, 0, 0, 0)
    assert m.excluded_pending == 0
    assert m.precision is None
    assert m.recall is None
    assert m.accuracy is None
    assert m.f1_score is None


def test_all_quadrants_classified_correctly():
    scenarios = [
        _scenario(True, True),   # TP
        _scenario(True, False),  # FN
        _scenario(False, True),  # FP
        _scenario(False, False), # TN
    ]
    m = detection_evaluation.evaluate(scenarios)
    assert m.true_positive == 1
    assert m.false_negative == 1
    assert m.false_positive == 1
    assert m.true_negative == 1
    assert m.excluded_pending == 0


def test_precision_recall_values():
    scenarios = [_scenario(True, True), _scenario(True, True), _scenario(True, False), _scenario(False, True)]
    m = detection_evaluation.evaluate(scenarios)
    # TP=2, FN=1, FP=1, TN=0
    assert m.precision == round(2 / 3, 4)
    assert m.recall == round(2 / 3, 4)
    assert m.f1_score == round(2 / 3, 4)


def test_perfect_detection():
    scenarios = [_scenario(True, True) for _ in range(5)] + [_scenario(False, False) for _ in range(3)]
    m = detection_evaluation.evaluate(scenarios)
    assert m.precision == 1.0
    assert m.recall == 1.0
    assert m.accuracy == 1.0
    assert m.f1_score == 1.0


# --- Regression: pending (unverified) scenarios must never feed the matrix --

def test_pending_scenario_excluded_from_matrix():
    pending = DetectionScenario(
        name="p", description="d", expected_detection=True,
        actual_detection=False,  # default -- NOT a verified "not detected"
        verification_status=VerificationStatus.PENDING,
    )
    m = detection_evaluation.evaluate([pending])
    assert m.true_positive == 0
    assert m.true_negative == 0
    assert m.false_positive == 0
    assert m.false_negative == 0
    assert m.excluded_pending == 1
    assert m.verified_total == 0
    assert m.precision is None


def test_mixed_pending_and_verified_only_counts_verified():
    pending = DetectionScenario(
        name="p", description="d", expected_detection=True, actual_detection=False,
        verification_status=VerificationStatus.PENDING,
    )
    verified = _scenario(True, True)
    m = detection_evaluation.evaluate([pending, verified])
    assert m.true_positive == 1
    assert m.excluded_pending == 1
    assert m.verified_total == 1


def test_verified_total_property():
    scenarios = [_scenario(True, True), _scenario(True, False), _scenario(False, True), _scenario(False, False)]
    m = detection_evaluation.evaluate(scenarios)
    assert m.verified_total == 4
