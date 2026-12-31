
from datetime import timedelta
from typing import Any

from pymongo.database import Database

from app.core.database import Collections
from app.core.security import utcnow


def _get_user_scans(
    db: Database,
    user_id: str,
    *,
    risk_level: str | None = None,
    scan_type: str | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Paginated, filterable, searchable user scans with ownership validation."""

    # Ownership check
    user = db[Collections.USERS].find_one({"_id": user_id})
    if not user:
        raise ValueError("User not found or not verified.")

    # Base filter
    query_filter: dict[str, Any] = {"user_id": user_id}

    if risk_level and risk_level != "all":
        query_filter["risk_level"] = risk_level

    if scan_type and scan_type != "all":
        query_filter["scan_type"] = scan_type

    if q:
        import re

        escaped = re.escape(q)
        query_filter["$or"] = [
            {"original_input": {"$regex": escaped, "$options": "i"}},
            {"detection_summary": {"$regex": escaped, "$options": "i"}},
        ]

    total = db[Collections.SCANS].count_documents(query_filter)

    skips = (page - 1) * page_size

    cursor = (
        db[Collections.SCANS]
        .find(query_filter)
        .sort([("created_at", -1)])
        .skip(skips)
        .limit(page_size)
    )

    items: list[dict[str, Any]] = []

    for doc in cursor:
        items.append(
            {
                "scan_id": str(doc["_id"]),
                "scan_type": doc["scan_type"],
                "risk_level": doc["risk_level"],
                "risk_score": doc["risk_score"],
                "detection_summary": doc["detection_summary"],
                "created_at": doc["created_at"],
            }
        )

    pages = max(1, (total + page_size - 1) // page_size)

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "has_next": page < pages,
        "has_prev": page > 1,
    }


def _delete_user_scan(
    db: Database,
    user_id: str,
    scan_id: str,
) -> bool:
    """Delete a scan only if owned by the current user."""

    result = db[Collections.SCANS].delete_one(
        {
            "_id": scan_id,
            "user_id": user_id,
        }
    )

    return result.deleted_count == 1


def _get_dashboard_summary(
    db: Database,
    user_id: str,
    days: int = 7,
) -> dict[str, Any]:
    """
    Return all-time dashboard statistics and date-filtered analytics.

    Summary cards and recent scans are all-time.
    Charts use the selected 7, 30, or 90-day period.
    """

    if days not in (7, 30, 90):
        raise ValueError("Days must be 7, 30, or 90.")

    now = utcnow()

    # Include today in the selected date range.
    today = now.date()
    start_date = today - timedelta(days=days - 1)

    start_datetime = now.replace(
        year=start_date.year,
        month=start_date.month,
        day=start_date.day,
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )

    pipeline = [
        {
            "$match": {
                "user_id": user_id,
            }
        },
        {
            "$facet": {
                # All-time total scans
                "total": [
                    {
                        "$count": "count"
                    }
                ],

                # All-time risk distribution
                "by_risk": [
                    {
                        "$group": {
                            "_id": "$risk_level",
                            "count": {"$sum": 1},
                        }
                    }
                ],

                # Last five scans
                "recent": [
                    {
                        "$sort": {
                            "created_at": -1
                        }
                    },
                    {
                        "$limit": 5
                    },
                ],

                # Scan type distribution for selected period
                "by_type": [
                    {
                        "$match": {
                            "created_at": {
                                "$gte": start_datetime
                            }
                        }
                    },
                    {
                        "$group": {
                            "_id": "$scan_type",
                            "count": {"$sum": 1},
                        }
                    },
                ],

                # Daily risk and activity statistics
                "daily": [
                    {
                        "$match": {
                            "created_at": {
                                "$gte": start_datetime
                            }
                        }
                    },
                    {
                        "$group": {
                            "_id": {
                                "$dateToString": {
                                    "format": "%Y-%m-%d",
                                    "date": "$created_at",
                                    "timezone": "UTC",
                                }
                            },
                            "total": {
                                "$sum": 1
                            },
                            "likely_scams": {
                                "$sum": {
                                    "$cond": [
                                        {
                                            "$eq": [
                                                "$risk_level",
                                                "likely_scam",
                                            ]
                                        },
                                        1,
                                        0,
                                    ]
                                }
                            },
                            "suspicious": {
                                "$sum": {
                                    "$cond": [
                                        {
                                            "$eq": [
                                                "$risk_level",
                                                "suspicious",
                                            ]
                                        },
                                        1,
                                        0,
                                    ]
                                }
                            },
                            "no_strong_warning": {
                                "$sum": {
                                    "$cond": [
                                        {
                                            "$eq": [
                                                "$risk_level",
                                                "no_strong_warning_signs",
                                            ]
                                        },
                                        1,
                                        0,
                                    ]
                                }
                            },
                        }
                    },
                    {
                        "$sort": {
                            "_id": 1
                        }
                    },
                ],
            }
        },
    ]

    result = list(
        db[Collections.SCANS].aggregate(pipeline)
    )

    r = result[0] if result else {}

    # --------------------------------------------------
    # All-time totals
    # --------------------------------------------------

    total_data = r.get("total", [])

    total_checks = (
        total_data[0].get("count", 0)
        if total_data
        else 0
    )

    by_risk = {
        "no_strong_warning_signs": 0,
        "suspicious": 0,
        "likely_scam": 0,
    }

    for entry in r.get("by_risk", []):
        label = entry.get("_id")

        if label in by_risk:
            by_risk[label] = entry.get("count", 0)

    # --------------------------------------------------
    # Recent scans
    # --------------------------------------------------

    recent_scans = []

    for doc in r.get("recent", []):
        recent_scans.append(
            {
                "scan_id": str(doc["_id"]),
                "scan_type": doc["scan_type"],
                "risk_level": doc["risk_level"],
                "risk_score": doc["risk_score"],
                "created_at": doc["created_at"],
            }
        )

    # --------------------------------------------------
    # Selected-period scan type distribution
    # --------------------------------------------------

    scan_types = {
        "message": 0,
        "url": 0,
        "qr": 0,
    }

    for entry in r.get("by_type", []):
        label = entry.get("_id")

        if label in scan_types:
            scan_types[label] = entry.get("count", 0)

    # --------------------------------------------------
    # Daily activity
    # --------------------------------------------------

    daily_lookup = {
        entry["_id"]: entry
        for entry in r.get("daily", [])
    }

    daily_activity = []

    # Fill missing dates with zero values.
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        date_key = day.isoformat()

        entry = daily_lookup.get(date_key, {})

        daily_activity.append(
            {
                "date": date_key,
                "total": entry.get("total", 0),
                "likely_scams": entry.get("likely_scams", 0),
                "suspicious": entry.get("suspicious", 0),
                "no_strong_warning": entry.get(
                    "no_strong_warning",
                    0,
                ),
            }
        )

    # --------------------------------------------------
    # Final dashboard response
    # --------------------------------------------------

    return {
        "total_checks": total_checks,
        "likely_scams": by_risk["likely_scam"],
        "suspicious": by_risk["suspicious"],
        "no_strong_warning": by_risk["no_strong_warning_signs"],
        "recent_scans": recent_scans,
        "analytics": {
            "scan_type_distribution": scan_types,
            "daily_activity": daily_activity,
        },
    }
