from datetime import datetime, time, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pymongo.database import Database

from app.api.deps import get_current_user, get_database
from app.core.database import Collections
from app.schemas.anomaly import IndividualAnomalyReport
from app.services.anomaly_service import compute_user_anomaly


router = APIRouter(prefix="/anomaly", tags=["behavioural-anomaly"])


@router.get("/me", response_model=IndividualAnomalyReport)
def get_my_anomaly_report(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_database),
) -> IndividualAnomalyReport:
    """Return the authenticated user's individual behavioural anomaly report."""
    return compute_user_anomaly(
        database=db,
        user_id=str(user["_id"]),
    )


class _DemoScanCollection:
    """Read-only in-memory collection used exclusively by the demo endpoint."""

    def __init__(self, scans: list[dict[str, Any]]) -> None:
        self.scans = scans

    def find(
        self,
        query: dict[str, Any],
        projection: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        user_id = query.get("user_id")
        date_filter = query.get("created_at", {})

        start = date_filter.get("$gte")
        end = date_filter.get("$lt")

        return [
            scan.copy()
            for scan in self.scans
            if scan.get("user_id") == user_id
            and isinstance(scan.get("created_at"), datetime)
            and start <= scan["created_at"] < end
        ]


class _DemoDatabase:
    """Minimal database adapter. It never connects to MongoDB."""

    def __init__(self, scans: list[dict[str, Any]]) -> None:
        self.scans = scans

    def __getitem__(self, collection_name: str) -> _DemoScanCollection:
        if collection_name != Collections.SCANS:
            raise KeyError(collection_name)

        return _DemoScanCollection(self.scans)


def _build_demo_scans(
    scenario: Literal["normal", "moderate", "high"],
    reference_time: datetime,
) -> list[dict[str, Any]]:
    """Create synthetic scan records for the existing anomaly scorer."""

    evaluation_end = datetime.combine(
        reference_time.date(),
        time.min,
        tzinfo=timezone.utc,
    )

    evaluation_start = evaluation_end - timedelta(days=7)
    baseline_start = evaluation_start - timedelta(days=14)

    demo_user_id = "cybersentinel-demo-user"
    scans: list[dict[str, Any]] = []

    scan_types = ["message", "url", "qr"]

    # Baseline: 2 safe scans every day for 14 complete days.
    # Total: 28 scans, with all 14 days represented.
    for day in range(14):
        for index in range(2):
            scans.append(
                {
                    "user_id": demo_user_id,
                    "created_at": baseline_start
                    + timedelta(days=day, hours=9 + index),
                    "risk_level": "safe",
                    "scan_type": scan_types[(day + index) % 3],
                }
            )

    if scenario == "normal":
        # 7 safe scans over 7 days.
        evaluation_records = [
            ("safe", scan_types[day % 3])
            for day in range(7)
        ]

    elif scenario == "moderate":
        # 10 scans, 4 high-risk and 6 safe.
        evaluation_records = [
            ("suspicious", "url"),
            ("safe", "message"),
            ("likely_scam", "message"),
            ("safe", "qr"),
            ("suspicious", "qr"),
            ("safe", "url"),
            ("likely_scam", "url"),
            ("safe", "message"),
            ("suspicious", "message"),
            ("safe", "qr"),
        ]

    else:
        # 28 high-risk scans over 7 days.
        # Increased frequency and high-risk proportion produce 100.
        evaluation_records = [
            ("suspicious", scan_types[index % 3])
            for index in range(28)
        ]

    for index, (risk_level, scan_type) in enumerate(evaluation_records):
        day = index % 7
        hour = 10 + (index // 7)

        scans.append(
            {
                "user_id": demo_user_id,
                "created_at": evaluation_start
                + timedelta(days=day, hours=hour),
                "risk_level": risk_level,
                "scan_type": scan_type,
            }
        )

    return scans


@router.get("/demo", response_model=IndividualAnomalyReport)
def get_anomaly_demo(
    scenario: Literal["normal", "moderate", "high"] = Query(
        default="normal"
    ),
) -> IndividualAnomalyReport:
    """
    Generate a simulated anomaly report.

    Uses synthetic in-memory scan records and the existing scoring service.
    Does not access or modify MongoDB.
    """
    reference_time = datetime.now(timezone.utc)
    demo_user_id = "cybersentinel-demo-user"

    synthetic_scans = _build_demo_scans(
        scenario=scenario,
        reference_time=reference_time,
    )

    demo_database = _DemoDatabase(synthetic_scans)

    return compute_user_anomaly(
        database=demo_database,  # type: ignore[arg-type]
        user_id=demo_user_id,
        reference_time=reference_time,
    )