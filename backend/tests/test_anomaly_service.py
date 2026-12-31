
from collections import Counter
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.core.database import Collections
from app.services.anomaly_service import (
    BASELINE_DAYS,
    EVALUATION_DAYS,
    HIGH_RISK_LEVELS,
    MIN_BASELINE_SCANS,
    MIN_COMPARISON_SCANS,
    _analysis_windows,
    _compute_frequency_factor,
    _compute_high_risk_factor,
    _compute_type_distribution_factor,
    _distribution_deviation,
    _eligibility_reason,
    _load_user_scans,
    _type_counts,
    _valid_scans,
    _z_two_proportions,
    compute_user_anomaly,
)


def make_scan(created_at, scan_type="message", risk_level="safe"):
    return {
        "created_at": created_at,
        "scan_type": scan_type,
        "risk_level": risk_level,
    }


def make_baseline(baseline_start, total_scans=20):
    scans = []

    for offset in range(BASELINE_DAYS):
        created_at = baseline_start + timedelta(days=offset, hours=12)
        scans.append((created_at, make_scan(created_at)))

    for index in range(total_scans - BASELINE_DAYS):
        created_at = baseline_start + timedelta(
            days=index % BASELINE_DAYS,
            hours=14 + index % 8,
        )
        scans.append((created_at, make_scan(created_at)))

    return scans


# 1
def test_analysis_windows_use_complete_utc_days():
    reference = datetime(2026, 12, 30, 15, 30, tzinfo=timezone.utc)

    baseline_start, evaluation_start, evaluation_end = (
        _analysis_windows(reference)
    )

    assert evaluation_end == datetime(2026, 12, 30, tzinfo=timezone.utc)
    assert evaluation_start == evaluation_end - timedelta(days=7)
    assert baseline_start == evaluation_start - timedelta(days=14)


# 2
def test_analysis_windows_normalize_naive_reference_to_utc():
    reference = datetime(2026, 12, 30, 15, 30)

    baseline_start, evaluation_start, evaluation_end = (
        _analysis_windows(reference)
    )

    assert baseline_start.tzinfo == timezone.utc
    assert evaluation_start.tzinfo == timezone.utc
    assert evaluation_end.tzinfo == timezone.utc


# 3
def test_valid_scans_returns_valid_records_and_invalid_count():
    timestamp = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)

    valid, invalid_count = _valid_scans([
        make_scan(timestamp),
        {"created_at": "invalid timestamp"},
    ])

    assert len(valid) == 1
    assert invalid_count == 1
    assert valid[0][0] == timestamp


# 4
def test_valid_scans_normalizes_naive_timestamps():
    timestamp = datetime(2026, 12, 20, 12)

    valid, invalid_count = _valid_scans([make_scan(timestamp)])

    assert invalid_count == 0
    assert valid[0][0].tzinfo == timezone.utc


# 5
def test_valid_scans_counts_missing_timestamps_as_invalid():
    valid, invalid_count = _valid_scans([
        {"scan_type": "message"},
        {"created_at": None},
    ])

    assert valid == []
    assert invalid_count == 2


# 6
def test_eligibility_requires_all_baseline_days():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    scans = make_baseline(baseline_start)
    scans = [
        item for item in scans
        if item[0].date() != baseline_start.date()
    ]

    assert _eligibility_reason(
        scans,
        baseline_start,
        evaluation_start,
    ) == "insufficient_history_days"


# 7
def test_eligibility_requires_minimum_baseline_scans():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    scans = make_baseline(baseline_start, total_scans=19)

    assert _eligibility_reason(
        scans,
        baseline_start,
        evaluation_start,
    ) == "insufficient_history_scans"


# 8
def test_eligibility_accepts_valid_baseline():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    scans = make_baseline(baseline_start, total_scans=20)

    assert _eligibility_reason(
        scans,
        baseline_start,
        evaluation_start,
    ) is None


# 9
def test_frequency_factor_has_expected_metric():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    baseline_counts = Counter({
        baseline_start.date() + timedelta(days=i): 2
        for i in range(14)
    })

    current_counts = Counter({
        evaluation_start.date() + timedelta(days=i): 4
        for i in range(7)
    })

    factor = _compute_frequency_factor(
        baseline_counts,
        current_counts,
        baseline_start,
        evaluation_start,
    )

    assert factor.metric == "scanning_frequency"


# 10
def test_frequency_factor_reports_daily_means():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    baseline_counts = Counter({
        baseline_start.date() + timedelta(days=i): 2
        for i in range(14)
    })

    current_counts = Counter({
        evaluation_start.date() + timedelta(days=i): 4
        for i in range(7)
    })

    factor = _compute_frequency_factor(
        baseline_counts,
        current_counts,
        baseline_start,
        evaluation_start,
    )

    assert factor.baseline["daily_mean"] == 2
    assert factor.current["daily_mean"] == 4


# 11
def test_frequency_factor_detects_increased_activity():
    baseline_start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    evaluation_start = baseline_start + timedelta(days=14)

    baseline_counts = Counter({
        baseline_start.date() + timedelta(days=i): 2
        for i in range(14)
    })

    current_counts = Counter({
        evaluation_start.date() + timedelta(days=i): 6
        for i in range(7)
    })

    factor = _compute_frequency_factor(
        baseline_counts,
        current_counts,
        baseline_start,
        evaluation_start,
    )

    assert factor.deviation_score > 0


# 12
def test_type_distribution_identical_counts_have_zero_deviation():
    counts = Counter({"message": 10, "url": 5, "qr": 5})

    deviation = _distribution_deviation(counts, counts)

    assert deviation == 0


# 13
def test_type_distribution_completely_different_has_maximum_deviation():
    baseline = Counter({"message": 10})
    current = Counter({"url": 10})

    deviation = _distribution_deviation(baseline, current)

    assert deviation == 1


# 14
def test_type_distribution_partial_difference_uses_total_variation():
    baseline = Counter({"message": 8, "url": 2})
    current = Counter({"message": 2, "url": 8})

    deviation = _distribution_deviation(baseline, current)

    assert deviation == pytest.approx(0.6)


# 15
def test_distribution_deviation_rejects_small_samples():
    baseline = Counter({"message": 4})
    current = Counter({"message": 10})

    assert _distribution_deviation(baseline, current) is None


# 16
def test_type_counts_ignore_unknown_scan_types():
    timestamp = datetime(2026, 12, 20, tzinfo=timezone.utc)

    scans = [
        (timestamp, make_scan(timestamp, "message")),
        (timestamp, make_scan(timestamp, "url")),
        (timestamp, make_scan(timestamp, "qr")),
        (timestamp, make_scan(timestamp, "unknown")),
    ]

    counts = _type_counts(scans)

    assert counts == Counter({
        "message": 1,
        "url": 1,
        "qr": 1,
    })


# 17
def test_type_distribution_factor_reports_recognized_scan_counts():
    baseline = Counter({"message": 5, "url": 5})
    current = Counter({"message": 5, "qr": 5})

    factor = _compute_type_distribution_factor(baseline, current)

    assert factor is not None
    assert factor.baseline["recognized_scan_count"] == 10
    assert factor.current["recognized_scan_count"] == 10


# 18
def test_z_two_proportions_returns_none_for_small_samples():
    assert _z_two_proportions(
        n1=4,
        x1=2,
        n2=20,
        x2=10,
    ) is None


# 19
def test_z_two_proportions_returns_none_for_empty_samples():
    assert _z_two_proportions(
        n1=0,
        x1=0,
        n2=20,
        x2=10,
    ) is None


# 20
def test_z_two_proportions_rejects_invalid_success_counts():
    assert _z_two_proportions(
        n1=20,
        x1=21,
        n2=20,
        x2=10,
    ) is None


# 21
def test_z_two_proportions_returns_finite_bounded_result():
    result = _z_two_proportions(
        n1=20,
        x1=10,
        n2=20,
        x2=15,
    )

    assert result is not None
    assert -10 <= result <= 10


# 22
def test_high_risk_factor_explains_insufficient_observations():
    timestamp = datetime(2026, 12, 20, tzinfo=timezone.utc)

    baseline = [
        (timestamp, make_scan(timestamp, risk_level="safe"))
        for _ in range(20)
    ]

    factor = _compute_high_risk_factor(baseline, [])

    assert factor is not None
    assert factor.deviation_score == 0
    assert "Insufficient observations" in factor.explanation


# 23
def test_empty_database_returns_insufficient_data_report():
    database = MagicMock()
    database[Collections.SCANS].find.return_value = []

    report = compute_user_anomaly(
        database,
        "test-user",
        datetime(2026, 12, 30, 15, tzinfo=timezone.utc),
    )

    assert report.anomaly_level == "insufficient_data"
    assert report.anomaly_score is None
    assert report.baseline_eligible is False


# 24
def test_load_user_scans_filters_user_and_date_range():
    database = MagicMock()
    collection = database[Collections.SCANS]
    collection.find.return_value = []

    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    end = datetime(2026, 12, 10, tzinfo=timezone.utc)

    _load_user_scans(database, "user-123", start, end)

    query = collection.find.call_args.args[0]

    assert query["user_id"] == "user-123"
    assert query["created_at"]["$gte"] == start
    assert query["created_at"]["$lt"] == end


# 25
def test_load_user_scans_rejects_equal_start_and_end():
    database = MagicMock()
    timestamp = datetime(2026, 12, 1, tzinfo=timezone.utc)

    with pytest.raises(ValueError, match="earlier"):
        _load_user_scans(
            database,
            "user-123",
            timestamp,
            timestamp,
        )


# 26
def test_analysis_constants_have_expected_values():
    assert BASELINE_DAYS == 14
    assert EVALUATION_DAYS == 7
    assert MIN_BASELINE_SCANS == 20
    assert MIN_COMPARISON_SCANS == 5
    assert HIGH_RISK_LEVELS == frozenset({
        "suspicious",
        "likely_scam",
    })
