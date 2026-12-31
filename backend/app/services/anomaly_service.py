
"""Individual behavioural anomaly detection service.

Compares a user's recent scanning behaviour with their own historical
baseline using read-only data from the existing scans collection.

Baseline:
- 14 complete UTC calendar days.
- All 14 days must contain at least one valid scan.
- At least 20 scans are required.

Evaluation:
- The following 7 complete UTC calendar days.
- At least 5 scans are required.

Scoring:
- Increased high-risk scan proportion: 80% weight.
- Increased scanning frequency: 20% weight.
- Decreased scanning frequency does not increase the score.
- Scan-type distribution is informational only.

Existing scan documents are never modified.
"""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, time, timedelta, timezone
from typing import Any

from pymongo.database import Database

from app.core.database import Collections
from app.schemas.anomaly import AnomalyFactor, IndividualAnomalyReport


BASELINE_DAYS = 14
EVALUATION_DAYS = 7

MIN_BASELINE_SCANS = 20
MIN_COMPARISON_SCANS = 5

HIGH_RISK_LEVELS = frozenset({
    "suspicious",
    "likely_scam",
})

RECOGNIZED_SCAN_TYPES = frozenset({
    "message",
    "url",
    "qr",
})

HIGH_RISK_WEIGHT = 0.80
FREQUENCY_WEIGHT = 0.20

FULL_CONFIDENCE_CURRENT_SCANS = 10


def _normalize_utc(value: datetime) -> datetime:
    """Normalize a datetime to UTC."""
    if not isinstance(value, datetime):
        raise ValueError("Invalid datetime supplied.")

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _analysis_windows(
    reference_time: datetime,
) -> tuple[datetime, datetime, datetime]:
    """Calculate the baseline and evaluation UTC windows."""
    reference_time = _normalize_utc(reference_time)

    evaluation_end = datetime.combine(
        reference_time.date(),
        time.min,
        tzinfo=timezone.utc,
    )

    evaluation_start = evaluation_end - timedelta(
        days=EVALUATION_DAYS
    )

    baseline_start = evaluation_start - timedelta(
        days=BASELINE_DAYS
    )

    return baseline_start, evaluation_start, evaluation_end


def _load_user_scans(
    database: Database,
    user_id: str,
    start: datetime,
    end: datetime,
) -> list[dict[str, Any]]:
    """Load scan records belonging only to the requested user."""
    start = _normalize_utc(start)
    end = _normalize_utc(end)

    if start >= end:
        raise ValueError(
            "The start datetime must be earlier than the end datetime."
        )

    collection = database[Collections.SCANS]

    cursor = collection.find(
        {
            "user_id": user_id,
            "created_at": {
                "$gte": start,
                "$lt": end,
            },
        },
        {
            "_id": 0,
            "user_id": 1,
            "created_at": 1,
            "risk_level": 1,
            "scan_type": 1,
        },
    )

    return list(cursor)


def _valid_scans(
    scans: list[dict[str, Any]],
) -> tuple[list[tuple[datetime, dict[str, Any]]], int]:
    """Return valid scans with normalized timestamps and invalid count."""
    valid: list[tuple[datetime, dict[str, Any]]] = []
    invalid_count = 0

    for scan in scans:
        created_at = scan.get("created_at")

        if not isinstance(created_at, datetime):
            invalid_count += 1
            continue

        try:
            normalized = _normalize_utc(created_at)
        except (TypeError, ValueError, OverflowError):
            invalid_count += 1
            continue

        valid.append((normalized, scan))

    return valid, invalid_count


def _eligibility_reason(
    scans: list[tuple[datetime, dict[str, Any]]],
    baseline_start: datetime,
    evaluation_start: datetime,
) -> str | None:
    """Explain why the historical baseline is not eligible."""
    baseline_start = _normalize_utc(baseline_start)
    evaluation_start = _normalize_utc(evaluation_start)

    baseline_scans = [
        (created_at, scan)
        for created_at, scan in scans
        if baseline_start <= created_at < evaluation_start
    ]

    represented_days = {
        created_at.date()
        for created_at, _ in baseline_scans
    }

    if len(represented_days) < BASELINE_DAYS:
        return "insufficient_history_days"

    if len(baseline_scans) < MIN_BASELINE_SCANS:
        return "insufficient_history_scans"

    return None


def _type_counts(
    scans: list[tuple[datetime, dict[str, Any]]],
) -> Counter:
    """Count recognized scan types and ignore unknown types."""
    counts: Counter = Counter()

    for _, scan in scans:
        scan_type = str(
            scan.get("scan_type", "")
        ).strip().lower()

        if scan_type in RECOGNIZED_SCAN_TYPES:
            counts[scan_type] += 1

    return counts


def _distribution_deviation(
    baseline: Counter,
    current: Counter,
) -> float | None:
    """Calculate total variation distance between two distributions."""
    baseline_total = sum(baseline.values())
    current_total = sum(current.values())

    if (
        baseline_total < MIN_COMPARISON_SCANS
        or current_total < MIN_COMPARISON_SCANS
    ):
        return None

    all_types = set(baseline) | set(current)

    deviation = sum(
        abs(
            (baseline.get(scan_type, 0) / baseline_total)
            - (current.get(scan_type, 0) / current_total)
        )
        for scan_type in all_types
    ) / 2.0

    return min(1.0, max(0.0, deviation))


def _compute_frequency_factor(
    baseline_counts: Counter,
    current_counts: Counter,
    baseline_start: datetime,
    evaluation_start: datetime,
) -> AnomalyFactor:
    """Compare average daily scanning frequency.

    The deviation and contribution remain normalized between 0 and 1.
    Only increased scanning frequency contributes to the score.
    """
    baseline_start = _normalize_utc(baseline_start)
    evaluation_start = _normalize_utc(evaluation_start)

    baseline_total = sum(baseline_counts.values())
    current_total = sum(current_counts.values())

    baseline_mean = baseline_total / BASELINE_DAYS
    current_mean = current_total / EVALUATION_DAYS

    if baseline_mean <= 0:
        deviation_score = 1.0 if current_mean > 0 else 0.0
    elif current_mean <= baseline_mean:
        deviation_score = 0.0
    else:
        relative_increase = (
            (current_mean - baseline_mean) / baseline_mean
        )
        deviation_score = min(1.0, relative_increase)

    contribution = deviation_score * FREQUENCY_WEIGHT

    if current_mean > baseline_mean:
        explanation = (
            "Scanning frequency increased from "
            f"{baseline_mean:.2f} to {current_mean:.2f} scans per day."
        )
    elif current_mean < baseline_mean:
        explanation = (
            "Scanning frequency decreased from "
            f"{baseline_mean:.2f} to {current_mean:.2f} scans per day. "
            "Decreased activity does not increase the anomaly score."
        )
    else:
        explanation = (
            "Scanning frequency remained consistent with the baseline."
        )

    return AnomalyFactor(
        metric="scanning_frequency",
        baseline={
            "total_scans": baseline_total,
            "daily_mean": round(baseline_mean, 2),
        },
        current={
            "total_scans": current_total,
            "daily_mean": round(current_mean, 2),
        },
        deviation_score=round(deviation_score, 4),
        contribution=round(contribution, 4),
        explanation=explanation,
    )


def _compute_type_distribution_factor(
    baseline: Counter,
    current: Counter,
) -> AnomalyFactor | None:
    """Report scan-type changes without treating them as security threats."""
    deviation = _distribution_deviation(baseline, current)

    if deviation is None:
        return None

    baseline_total = sum(baseline.values())
    current_total = sum(current.values())

    baseline_data = {
        "recognized_scan_count": baseline_total,
        "message": baseline.get("message", 0),
        "url": baseline.get("url", 0),
        "qr": baseline.get("qr", 0),
    }

    current_data = {
        "recognized_scan_count": current_total,
        "message": current.get("message", 0),
        "url": current.get("url", 0),
        "qr": current.get("qr", 0),
    }

    if deviation > 0:
        explanation = (
            "The distribution of scan types changed compared with "
            "the historical baseline. This is informational and "
            "does not independently increase the anomaly score."
        )
    else:
        explanation = (
            "Scan-type distribution is consistent with the "
            "historical baseline."
        )

    return AnomalyFactor(
        metric="scan_type_distribution",
        baseline=baseline_data,
        current=current_data,
        deviation_score=round(deviation, 4),
        contribution=0.0,
        explanation=explanation,
    )


def _z_two_proportions(
    n1: int,
    x1: int,
    n2: int,
    x2: int,
) -> float | None:
    """Calculate a bounded two-proportion z-score."""
    if (
        n1 < MIN_COMPARISON_SCANS
        or n2 < MIN_COMPARISON_SCANS
        or x1 < 0
        or x2 < 0
        or x1 > n1
        or x2 > n2
    ):
        return None

    pooled_total = n1 + n2
    pooled_successes = x1 + x2

    if pooled_total <= 0:
        return None

    pooled_proportion = pooled_successes / pooled_total

    standard_error = math.sqrt(
        pooled_proportion
        * (1.0 - pooled_proportion)
        * ((1.0 / n1) + (1.0 / n2))
    )

    if standard_error == 0:
        return 0.0

    proportion1 = x1 / n1
    proportion2 = x2 / n2

    z_score = (proportion2 - proportion1) / standard_error

    if not math.isfinite(z_score):
        return None

    return max(-10.0, min(10.0, z_score))


def _compute_high_risk_factor(
    baseline_scans: list[tuple[datetime, dict[str, Any]]],
    current_scans: list[tuple[datetime, dict[str, Any]]],
) -> AnomalyFactor:
    """Measure an increase in high-risk scan proportion.

    The deviation and contribution remain normalized between 0 and 1.
    """
    baseline_total = len(baseline_scans)
    current_total = len(current_scans)

    baseline_high = sum(
        1
        for _, scan in baseline_scans
        if str(scan.get("risk_level", "")).strip().lower()
        in HIGH_RISK_LEVELS
    )

    current_high = sum(
        1
        for _, scan in current_scans
        if str(scan.get("risk_level", "")).strip().lower()
        in HIGH_RISK_LEVELS
    )

    baseline_data = {
        "high_risk_scans": baseline_high,
        "total_scans": baseline_total,
    }

    current_data = {
        "high_risk_scans": current_high,
        "total_scans": current_total,
    }

    if (
        baseline_total < MIN_COMPARISON_SCANS
        or current_total < MIN_COMPARISON_SCANS
    ):
        return AnomalyFactor(
            metric="high_risk_scan_proportion",
            baseline=baseline_data,
            current=current_data,
            deviation_score=0.0,
            contribution=0.0,
            explanation=(
                "Insufficient observations to compare high-risk "
                "scan proportions reliably."
            ),
        )

    baseline_proportion = baseline_high / baseline_total
    current_proportion = current_high / current_total

    proportion_increase = max(
        0.0,
        current_proportion - baseline_proportion,
    )

    # A 50-percentage-point increase reaches the maximum deviation.
    raw_deviation = min(
        1.0,
        proportion_increase * 2.0,
    )

    sample_confidence = min(
        current_total / FULL_CONFIDENCE_CURRENT_SCANS,
        1.0,
    )

    deviation_score = raw_deviation * sample_confidence
    contribution = deviation_score * HIGH_RISK_WEIGHT

    if proportion_increase > 0:
        explanation = (
            "High-risk scan proportion increased by "
            f"{proportion_increase * 100:.1f} percentage points "
            "compared with the historical baseline."
        )
    else:
        explanation = (
            "High-risk scan proportion has not increased "
            "compared with the historical baseline."
        )

    if sample_confidence < 1.0:
        explanation += (
            " Confidence is reduced because the evaluation sample "
            "contains fewer than 10 scans."
        )

    return AnomalyFactor(
        metric="high_risk_scan_proportion",
        baseline=baseline_data,
        current=current_data,
        deviation_score=round(deviation_score, 4),
        contribution=round(contribution, 4),
        explanation=explanation,
    )


def _determine_anomaly_level(score: float) -> str:
    """Convert the anomaly score into a severity level."""
    if score <= 33:
        return "normal"

    if score <= 66:
        return "moderate"

    return "high"


def compute_user_anomaly(
    database: Database,
    user_id: str,
    reference_time: datetime | None = None,
) -> IndividualAnomalyReport:
    """Compute an individual behavioural anomaly report."""
    if not user_id:
        raise ValueError("user_id cannot be empty.")

    reference_time = _normalize_utc(
        reference_time or datetime.now(timezone.utc)
    )

    baseline_start, evaluation_start, evaluation_end = (
        _analysis_windows(reference_time)
    )

    raw_scans = _load_user_scans(
        database=database,
        user_id=user_id,
        start=baseline_start,
        end=evaluation_end,
    )

    valid_scans, _invalid_count = _valid_scans(raw_scans)

    baseline_scans = [
        (created_at, scan)
        for created_at, scan in valid_scans
        if baseline_start <= created_at < evaluation_start
    ]

    current_scans = [
        (created_at, scan)
        for created_at, scan in valid_scans
        if evaluation_start <= created_at < evaluation_end
    ]

    eligibility_reason = _eligibility_reason(
        valid_scans,
        baseline_start,
        evaluation_start,
    )

    if eligibility_reason is not None:
        if eligibility_reason == "insufficient_history_days":
            explanation = (
                "Insufficient historical data. All 14 complete "
                "baseline days must contain at least one valid scan."
            )
        else:
            explanation = (
                "Insufficient historical data. At least 20 scans "
                "are required across the 14-day baseline."
            )

        return IndividualAnomalyReport(
            user_id=user_id,
            anomaly_score=None,
            anomaly_level="insufficient_data",
            baseline_eligible=False,
            factors=[],
            explanation=explanation,
        )

    if len(current_scans) < MIN_COMPARISON_SCANS:
        return IndividualAnomalyReport(
            user_id=user_id,
            anomaly_score=None,
            anomaly_level="insufficient_data",
            baseline_eligible=True,
            factors=[],
            explanation=(
                "Historical baseline is available, but at least "
                f"{MIN_COMPARISON_SCANS} evaluation scans are required "
                "to produce a reliable comparison."
            ),
        )

    baseline_daily_counts = Counter(
        created_at.date()
        for created_at, _ in baseline_scans
    )

    current_daily_counts = Counter(
        created_at.date()
        for created_at, _ in current_scans
    )

    frequency_factor = _compute_frequency_factor(
        baseline_daily_counts,
        current_daily_counts,
        baseline_start,
        evaluation_start,
    )

    high_risk_factor = _compute_high_risk_factor(
        baseline_scans,
        current_scans,
    )

    baseline_type_counts = _type_counts(baseline_scans)
    current_type_counts = _type_counts(current_scans)

    type_factor = _compute_type_distribution_factor(
        baseline_type_counts,
        current_type_counts,
    )

    factors = [
        high_risk_factor,
        frequency_factor,
    ]

    if type_factor is not None:
        factors.append(type_factor)

    # Factor contributions are normalized to 0–1.
    # Convert the weighted total into the API's 0–100 score.
    normalized_score = sum(
        factor.contribution for factor in factors
    )

    anomaly_score = round(
        min(100.0, max(0.0, normalized_score * 100.0)),
        2,
    )

    anomaly_level = _determine_anomaly_level(anomaly_score)

    contributing_factors = [
        factor.explanation
        for factor in factors
        if factor.contribution > 0
    ]

    if contributing_factors:
        explanation = (
            "The anomaly score is influenced by: "
            + " ".join(contributing_factors)
        )
    else:
        explanation = (
            "No meaningful increase in measured security-related "
            "behaviour was detected compared with the user's baseline."
        )

    explanation += (
        f" Overall anomaly score: {anomaly_score:.2f}/100 "
        f"({anomaly_level}). This score indicates behavioural "
        "deviation and does not prove malicious activity."
    )

    return IndividualAnomalyReport(
        user_id=user_id,
        anomaly_score=anomaly_score,
        anomaly_level=anomaly_level,
        baseline_eligible=True,
        factors=factors,
        explanation=explanation,
    )
