
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api import anomaly as anomaly_api
from app.api.deps import get_current_user, get_database
from app.core.database import Collections
from app.main import app
from app.services.anomaly_service import compute_user_anomaly


# ---------------------------------------------------------------------
# Fixed test configuration
# ---------------------------------------------------------------------

REFERENCE_TIME = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)

BASELINE_START = datetime(2026, 12, 11, 0, 0, tzinfo=timezone.utc)
EVALUATION_START = datetime(2026, 12, 25, 0, 0, tzinfo=timezone.utc)

TEST_USER_ID = "test-user-001"
OTHER_USER_ID = "test-user-002"


# ---------------------------------------------------------------------
# Synthetic scan-data helpers
# ---------------------------------------------------------------------

def make_scans(
    user_id: str,
    start_date: datetime,
    daily_scan_count: int,
    total_days: int,
    high_risk_per_day: int = 0,
    scan_types: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Generate synthetic scan records.

    No real database records are created or modified.
    """

    if scan_types is None:
        scan_types = ["message", "url"]

    scans = []

    for day in range(total_days):
        current_day = start_date + timedelta(days=day)

        for scan_number in range(daily_scan_count):
            risk_level = (
                "suspicious"
                if scan_number < high_risk_per_day
                else "safe"
            )

            scan_type = scan_types[
                scan_number % len(scan_types)
            ]

            scans.append(
                {
                    "user_id": user_id,
                    "created_at": current_day
                    + timedelta(
                        hours=9,
                        minutes=scan_number * 10,
                    ),
                    "risk_level": risk_level,
                    "scan_type": scan_type,
                }
            )

    return scans


def make_complete_dataset(
    user_id: str = TEST_USER_ID,
    current_daily_scans: int = 2,
    current_high_risk_per_day: int = 0,
    current_scan_types: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Create a complete 14-day baseline and 7-day evaluation dataset.

    Baseline:
        14 days, 2 safe scans per day.

    Evaluation:
        7 days, configurable scan behaviour.
    """

    baseline_scans = make_scans(
        user_id=user_id,
        start_date=BASELINE_START,
        daily_scan_count=2,
        total_days=14,
        high_risk_per_day=0,
        scan_types=["message", "url"],
    )

    evaluation_scans = make_scans(
        user_id=user_id,
        start_date=EVALUATION_START,
        daily_scan_count=current_daily_scans,
        total_days=7,
        high_risk_per_day=current_high_risk_per_day,
        scan_types=current_scan_types or ["message", "url"],
    )

    return baseline_scans + evaluation_scans


# ---------------------------------------------------------------------
# Fake MongoDB collection and database
# ---------------------------------------------------------------------

class FakeScanCollection:
    """
    Minimal in-memory replacement for the scans collection.

    Supports the query structure used by anomaly_service.py.
    """

    def __init__(self, documents: list[dict[str, Any]]):
        self.documents = documents

    def find(
        self,
        query: dict[str, Any],
        projection: dict[str, int] | None = None,
    ) -> list[dict[str, Any]]:

        user_id = query.get("user_id")

        created_at_filter = query.get("created_at", {})

        start = created_at_filter.get("$gte")
        end = created_at_filter.get("$lt")

        matching_documents = []

        for document in self.documents:
            if document.get("user_id") != user_id:
                continue

            created_at = document.get("created_at")

            if start is not None and created_at < start:
                continue

            if end is not None and created_at >= end:
                continue

            matching_documents.append(dict(document))

        return matching_documents


class FakeDatabase:
    """
    Minimal in-memory database replacement.

    Only the scans collection is supported.
    """

    def __init__(self, documents: list[dict[str, Any]]):
        self.scans_collection = FakeScanCollection(documents)

    def __getitem__(self, collection_name: str):
        assert collection_name == Collections.SCANS

        return self.scans_collection


# ---------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------

@pytest.fixture
def normal_database():
    """Database containing normal synthetic user behaviour."""

    documents = make_complete_dataset()

    return FakeDatabase(documents)


@pytest.fixture
def client(monkeypatch):
    """
    API test client using synthetic data.

    The API receives the same fixed reference date as the dataset.
    Application startup is intentionally not triggered, avoiding
    real MongoDB connections and index creation.
    """

    fake_database = FakeDatabase(
        make_complete_dataset()
    )

    app.dependency_overrides[get_current_user] = lambda: {
        "_id": TEST_USER_ID
    }

    app.dependency_overrides[get_database] = lambda: fake_database

    # Patch the function used by the API route.
    # This ensures the API evaluates the synthetic records using
    # REFERENCE_TIME instead of the actual system date.
    monkeypatch.setattr(
        anomaly_api,
        "compute_user_anomaly",
        lambda database, user_id: compute_user_anomaly(
            database=database,
            user_id=user_id,
            reference_time=REFERENCE_TIME,
        ),
    )

    test_client = TestClient(app)

    try:
        yield test_client

    finally:
        test_client.close()
        app.dependency_overrides.clear()


# ---------------------------------------------------------------------
# Test 1: Insufficient baseline history
# ---------------------------------------------------------------------

def test_insufficient_history_response():
    """Insufficient baseline history must not produce a score."""

    baseline_scans = make_scans(
        user_id=TEST_USER_ID,
        start_date=BASELINE_START,
        daily_scan_count=2,
        total_days=5,
        high_risk_per_day=0,
    )

    evaluation_scans = make_scans(
        user_id=TEST_USER_ID,
        start_date=EVALUATION_START,
        daily_scan_count=2,
        total_days=7,
        high_risk_per_day=0,
    )

    database = FakeDatabase(
        baseline_scans + evaluation_scans
    )

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.anomaly_level == "insufficient_data"
    assert report.anomaly_score is None
    assert report.baseline_eligible is False
    assert report.factors == []


# ---------------------------------------------------------------------
# Test 2: Insufficient evaluation scans
# ---------------------------------------------------------------------

def test_insufficient_evaluation_scans():
    """Fewer than five evaluation scans must return insufficient data."""

    baseline_scans = make_scans(
        user_id=TEST_USER_ID,
        start_date=BASELINE_START,
        daily_scan_count=2,
        total_days=14,
        high_risk_per_day=0,
    )

    evaluation_scans = make_scans(
        user_id=TEST_USER_ID,
        start_date=EVALUATION_START,
        daily_scan_count=4,
        total_days=1,
        high_risk_per_day=0,
    )

    database = FakeDatabase(
        baseline_scans + evaluation_scans
    )

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.anomaly_level == "insufficient_data"
    assert report.anomaly_score is None
    assert report.baseline_eligible is True
    assert report.factors == []


# ---------------------------------------------------------------------
# Test 3: Normal behaviour
# ---------------------------------------------------------------------

def test_complete_normal_behaviour(normal_database):
    """Consistent scanning behaviour should produce a normal score."""

    report = compute_user_anomaly(
        database=normal_database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.baseline_eligible is True
    assert report.anomaly_level == "normal"
    assert report.anomaly_score == pytest.approx(0.0)

    assert len(report.factors) == 3

    for factor in report.factors:
        assert 0 <= factor.deviation_score <= 1
        assert factor.contribution == pytest.approx(0.0)


# ---------------------------------------------------------------------
# Test 4: Moderate behavioural change
# ---------------------------------------------------------------------

def test_complete_moderate_behavioural_change():
    """
    Increased scan frequency and high-risk scan proportion
    should produce a moderate anomaly score.
    """

    documents = make_complete_dataset(
        current_daily_scans=3,
        current_high_risk_per_day=1,
        current_scan_types=["message", "message", "url"],
    )

    database = FakeDatabase(documents)

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.baseline_eligible is True
    assert report.anomaly_level == "moderate"

    assert report.anomaly_score == pytest.approx(
        63.34,
        abs=0.02,
    )

    assert len(report.factors) == 3

    high_risk_factor = next(
        factor
        for factor in report.factors
        if factor.metric == "high_risk_scan_proportion"
    )

    frequency_factor = next(
        factor
        for factor in report.factors
        if factor.metric == "scanning_frequency"
    )

    assert high_risk_factor.contribution > 0
    assert frequency_factor.contribution > 0


# ---------------------------------------------------------------------
# Test 5: High behavioural change
# ---------------------------------------------------------------------

def test_complete_high_behavioural_change():
    """
    A significant increase in high-risk scans and scan frequency
    should produce a high anomaly score.
    """

    documents = make_complete_dataset(
        current_daily_scans=6,
        current_high_risk_per_day=5,
        current_scan_types=[
            "url",
            "url",
            "url",
            "qr",
            "qr",
            "message",
        ],
    )

    database = FakeDatabase(documents)

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.baseline_eligible is True
    assert report.anomaly_level == "high"
    assert report.anomaly_score == pytest.approx(100.0)

    assert len(report.factors) == 3

    for factor in report.factors:
        assert 0 <= factor.deviation_score <= 1
        assert 0 <= factor.contribution <= 1


# ---------------------------------------------------------------------
# Test 6: Scan-type distribution is informational only
# ---------------------------------------------------------------------

def test_scan_type_distribution_does_not_increase_score():
    """
    A change in scan-type distribution alone must not increase
    the final anomaly score.
    """

    documents = make_complete_dataset(
        current_daily_scans=2,
        current_high_risk_per_day=0,
        current_scan_types=["qr"],
    )

    database = FakeDatabase(documents)

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.baseline_eligible is True
    assert report.anomaly_level == "normal"
    assert report.anomaly_score == pytest.approx(0.0)

    type_factor = next(
        factor
        for factor in report.factors
        if factor.metric == "scan_type_distribution"
    )

    assert type_factor.deviation_score > 0
    assert type_factor.contribution == pytest.approx(0.0)


# ---------------------------------------------------------------------
# Test 7: User data isolation
# ---------------------------------------------------------------------

def test_user_data_isolation():
    """
    Another user's high-risk behaviour must not affect
    the target user's anomaly score.
    """

    target_user_scans = make_complete_dataset(
        user_id=TEST_USER_ID,
        current_daily_scans=2,
        current_high_risk_per_day=0,
    )

    other_user_scans = make_complete_dataset(
        user_id=OTHER_USER_ID,
        current_daily_scans=6,
        current_high_risk_per_day=5,
    )

    database = FakeDatabase(
        target_user_scans + other_user_scans
    )

    report = compute_user_anomaly(
        database=database,
        user_id=TEST_USER_ID,
        reference_time=REFERENCE_TIME,
    )

    assert report.user_id == TEST_USER_ID
    assert report.baseline_eligible is True
    assert report.anomaly_level == "normal"
    assert report.anomaly_score == pytest.approx(0.0)


# ---------------------------------------------------------------------
# Test 8: API endpoint
# ---------------------------------------------------------------------

def test_anomaly_api_endpoint(client):
    """
    Authenticated API endpoint must return the expected report
    using synthetic data and the fixed reference date.
    """

    response = client.get("/api/anomaly/me")

    assert response.status_code == 200

    data = response.json()

    assert data["user_id"] == TEST_USER_ID
    assert data["baseline_eligible"] is True
    assert data["anomaly_level"] == "normal"
    assert data["anomaly_score"] == pytest.approx(0.0)

    assert len(data["factors"]) == 3

    for factor in data["factors"]:
        assert 0 <= factor["deviation_score"] <= 1
        assert 0 <= factor["contribution"] <= 1

    assert isinstance(data["explanation"], str)
    assert data["explanation"].strip() != ""
