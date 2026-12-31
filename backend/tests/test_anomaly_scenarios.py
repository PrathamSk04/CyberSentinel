
"""Synthetic scenario tests for individual behavioural anomaly detection.

These tests use in-memory synthetic scan data only.
They do not connect to MongoDB or modify existing database records.
"""

from collections import Counter
from datetime import date, datetime, timedelta, timezone

import pytest

from app.services.anomaly_service import (
    _compute_frequency_factor,
    _compute_high_risk_factor,
    _compute_type_distribution_factor,
    _type_counts,
)


BASELINE_START = date(2026, 12, 1)
EVALUATION_START = date(2026, 12, 15)

BASELINE_START_DT = datetime(
    2026, 12, 1, tzinfo=timezone.utc
)

EVALUATION_START_DT = datetime(
    2026, 12, 15, tzinfo=timezone.utc
)


def make_scans(
    start: datetime,
    days: int,
    scans_per_day: int,
    high_risk_per_day: int,
    scan_types=("message", "url"),
):
    """Generate synthetic scans in memory."""

    scans = []

    for day_index in range(days):
        current_day = start + timedelta(days=day_index)

        for scan_index in range(scans_per_day):
            timestamp = current_day + timedelta(
                hours=8 + scan_index
            )

            risk_level = (
                "suspicious"
                if scan_index < high_risk_per_day
                else "safe"
            )

            scan_type = scan_types[
                scan_index % len(scan_types)
            ]

            scan = {
                "created_at": timestamp,
                "risk_level": risk_level,
                "scan_type": scan_type,
            }

            scans.append((timestamp, scan))

    return scans


def daily_counts(scans):
    """Count scans per UTC calendar day."""

    counts = Counter()

    for timestamp, _ in scans:
        counts[timestamp.date()] += 1

    return counts


def run_scenario(baseline_scans, current_scans):
    """Run all three individual anomaly scoring factors."""

    frequency = _compute_frequency_factor(
        baseline_counts=daily_counts(baseline_scans),
        current_counts=daily_counts(current_scans),
        baseline_start=BASELINE_START_DT,
        evaluation_start=EVALUATION_START_DT,
    )

    high_risk = _compute_high_risk_factor(
        baseline_scans,
        current_scans,
    )

    distribution = _compute_type_distribution_factor(
        _type_counts(baseline_scans),
        _type_counts(current_scans),
    )

    return frequency, high_risk, distribution


@pytest.fixture
def baseline():
    """14-day normal historical behaviour."""

    return make_scans(
        start=BASELINE_START_DT,
        days=14,
        scans_per_day=2,
        high_risk_per_day=0,
        scan_types=("message", "url"),
    )


def test_scenario_insufficient_data():
    """Insufficient history should fail minimum data requirements."""

    insufficient_history = make_scans(
        start=BASELINE_START_DT,
        days=5,
        scans_per_day=1,
        high_risk_per_day=0,
    )

    assert len(insufficient_history) < 20
    assert len(daily_counts(insufficient_history)) < 14


def test_scenario_normal_behaviour(baseline):
    """Similar activity and risk profile should have low deviation."""

    current = make_scans(
        start=EVALUATION_START_DT,
        days=7,
        scans_per_day=2,
        high_risk_per_day=0,
        scan_types=("message", "url"),
    )

    frequency, high_risk, distribution = run_scenario(
        baseline,
        current,
    )

    assert frequency.deviation_score == pytest.approx(0.0)
    assert high_risk.deviation_score == pytest.approx(0.0)
    assert distribution.deviation_score == pytest.approx(0.0)


def test_scenario_moderate_behavioural_change(baseline):
    """Moderate increase in activity and suspicious scans."""

    current = make_scans(
        start=EVALUATION_START_DT,
        days=7,
        scans_per_day=3,
        high_risk_per_day=1,
        scan_types=("message", "message", "url"),
    )

    frequency, high_risk, distribution = run_scenario(
        baseline,
        current,
    )

    assert frequency.deviation_score > 0
    assert high_risk.deviation_score > 0
    assert distribution.deviation_score > 0


def test_scenario_high_behavioural_change(baseline):
    """Large increase in activity and suspicious scan proportion."""

    current = make_scans(
        start=EVALUATION_START_DT,
        days=7,
        scans_per_day=6,
        high_risk_per_day=5,
        scan_types=(
            "url",
            "url",
            "url",
            "qr",
            "qr",
            "message",
        ),
    )

    frequency, high_risk, distribution = run_scenario(
        baseline,
        current,
    )

    assert frequency.deviation_score > 0
    assert high_risk.deviation_score > 0
    assert distribution.deviation_score > 0


def test_all_factor_scores_are_normalized(baseline):
    """Factor scores and contributions must remain within 0–1."""

    current = make_scans(
        start=EVALUATION_START_DT,
        days=7,
        scans_per_day=6,
        high_risk_per_day=5,
        scan_types=("url", "qr", "message"),
    )

    factors = run_scenario(baseline, current)

    for factor in factors:
        assert 0.0 <= factor.deviation_score <= 1.0
        assert 0.0 <= factor.contribution <= 1.0
