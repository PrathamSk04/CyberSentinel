from datetime import datetime, timezone

from fastapi import APIRouter, Response, status

from app.core.config import get_settings
from app.core.database import Collections, get_db, ping_db
from app.core.indexes import summarize_indexes
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(response: Response) -> HealthResponse:
    """Verify FastAPI responsiveness and live MongoDB connectivity.

    Returns 200 when MongoDB is reachable and 503 when disconnected.
    Never returns connection strings, credentials, or fallback fake data.
    """
    settings = get_settings()
    connected, db_error = ping_db()
    collections_ready = False

    if connected:
        try:
            index_map = summarize_indexes(get_db())
            collections_ready = all(len(index_map.get(name, [])) > 0 for name in Collections.ALL)
        except Exception:
            collections_ready = False

    if not connected:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return HealthResponse(
        status="ok" if connected else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        database_engine="mongodb",
        database_status="connected" if connected else "disconnected",
        database_error=db_error,
        collections_ready=collections_ready,
        timestamp=datetime.now(timezone.utc),
    )
