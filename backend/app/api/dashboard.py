
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pymongo.database import Database

from app.api.deps import get_current_user, get_database, verify_csrf
from app.core.config import get_settings
from app.detection.threatpulse import (
    get_all_advisories,
    get_failure_status,
    refresh_all_feeds,
)
from app.services.dashboard_service import (
    _delete_user_scan,
    _get_dashboard_summary,
    _get_user_scans,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard", "threatpulse"])


def _normalize_datetime(value: Any) -> datetime:
    """Convert supported datetime values into timezone-aware UTC."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return datetime.now(timezone.utc)

    if not isinstance(value, datetime):
        return datetime.now(timezone.utc)

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


@router.get("/summary")
def dashboard_summary(
    days: int = Query(default=7, ge=7, le=90),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Return all-time summary and date-filtered analytics."""

    if days not in (7, 30, 90):
        raise HTTPException(
            status_code=422,
            detail="Days must be 7, 30, or 90.",
        )

    return _get_dashboard_summary(
        db,
        str(user["_id"]),
        days=days,
    )


@router.get("/recent-scans")
def recent_scans(
    risk_level: str = Query(default="all"),
    scan_type: str = Query(default="all"),
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=50),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    return _get_user_scans(
        db,
        str(user["_id"]),
        risk_level=risk_level,
        scan_type=scan_type,
        q=q.strip() or None,
        page=page,
        page_size=page_size,
    )


@router.delete("/scans/{scan_id}")
def delete_scan(
    scan_id: str,
    user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> dict[str, str]:
    if _delete_user_scan(db, str(user["_id"]), scan_id):
        return {"detail": "Scan deleted successfully."}

    raise HTTPException(
        status_code=404,
        detail="Scan not found or access denied.",
    )


@router.get("/threatpulse/feeds")
def threatpulse_feeds(
    refresh: bool = Query(default=False),
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get curated threat intelligence from verified official feeds."""

    settings = get_settings()

    advisories = get_all_advisories()
    failure_status = get_failure_status()

    now = datetime.now(timezone.utc)

    refresh_interval = timedelta(
        hours=settings.threatpulse_refresh_hours
    )

    def needs_refresh(status_info: dict[str, Any]) -> bool:
        """Check whether a feed has exceeded its refresh interval."""
        last_refresh = status_info.get("last_refresh")
        last_failure = status_info.get("last_failure")

        attempts = [
            _normalize_datetime(value)
            for value in (last_refresh, last_failure)
            if value is not None
        ]

        if not attempts:
            return True

        last_attempt = max(attempts)

        return now - last_attempt >= refresh_interval

    # Refresh manually, when no cache exists, or when a feed is due.
    automatic_refresh_due = any(
        needs_refresh(info)
        for info in failure_status.values()
    )

    if refresh or not advisories or automatic_refresh_due:
        refresh_all_feeds()

        advisories = get_all_advisories()
        failure_status = get_failure_status()

    feed_names = {
        "cisa_kev": "CISA KEV",
        "ncsc_uk": "NCSC UK",
        "cert_eu": "CERT-EU",
    }

    now = datetime.now(timezone.utc)
    now_ts = now.timestamp()

    feed_data: dict[str, dict[str, Any]] = {}

    # Include all available cached feeds.
    for feed_key, feed_advisories in advisories.items():

        if not isinstance(feed_advisories, dict):
            continue

        sorted_advisories = sorted(
            feed_advisories.values(),
            key=lambda advisory: _normalize_datetime(
                advisory.get("published")
            ),
            reverse=True,
        )

        status_info = failure_status.get(feed_key, {})
        last_refresh = status_info.get("last_refresh")

        items = []

        for idx, advisory in enumerate(sorted_advisories):

            published_datetime = _normalize_datetime(
                advisory.get("published")
            )

            description = str(
                advisory.get("description") or ""
            )

            items.append(
                {
                    "id": idx,
                    "title": advisory.get(
                        "title",
                        "Untitled advisory",
                    ),
                    "description": (
                        description[:200] + "..."
                        if len(description) > 200
                        else description
                    ),
                    "link": advisory.get("link", ""),
                    "published": published_datetime.strftime(
                        "%b %d, %Y"
                    ),
                    "source": advisory.get(
                        "source_name",
                        feed_names.get(feed_key, feed_key),
                    ),
                    "age_hours": round(
                        max(
                            1.0,
                            (now_ts - published_datetime.timestamp()) / 3600,
                        ),
                        1,
                    ),
                }
            )

        feed_data[feed_names.get(feed_key, feed_key)] = {
            "advisories": items,
            "last_refresh": (
                _normalize_datetime(last_refresh).isoformat()
                if last_refresh
                else None
            ),
            "status": (
                "fresh"
                if status_info.get("success", False)
                else "stale"
            ),
            "failure_count": status_info.get("failure_count", 0),
        }

    return {"feeds": feed_data}


@router.get("/threatpulse/status")
def threatpulse_status(
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get ThreatPulse refresh status and freshness indicators."""

    raw_status = get_failure_status()
    serialized: dict[str, Any] = {}

    for key, info in raw_status.items():

        last_refresh = info.get("last_refresh")
        last_failure = info.get("last_failure")

        serialized[key] = {
            "last_refresh": (
                _normalize_datetime(last_refresh).isoformat()
                if last_refresh
                else None
            ),
            "failure_count": info.get("failure_count", 0),
            "last_failure": (
                _normalize_datetime(last_failure).isoformat()
                if last_failure
                else None
            ),
            "success": info.get("success", False),
        }

    return {"status": serialized}
