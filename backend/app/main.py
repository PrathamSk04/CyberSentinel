
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.anomaly import router as anomaly_router
from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.health import router as health_router
from app.api.profile import router as profile_router
from app.api.qr import router as qr_router
from app.api.scans import router as scans_router
from app.core.config import get_settings
from app.core.database import close_db, get_db, ping_db
from app.core.exceptions import register_exception_handlers
from app.core.indexes import ensure_indexes
from app.core.logging_config import configure_logging
from app.detection.ml_classifier import ml_classifier

logger = logging.getLogger("cybersentinel.main")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging, verify MongoDB connectivity, and ensure indexes on startup."""
    configure_logging()
    settings = get_settings()
    logger.info(
        "Starting %s v%s (%s)",
        settings.app_name,
        settings.app_version,
        settings.app_env,
    )

    connected, err = ping_db()
    if connected:
        logger.info(
            "MongoDB connected successfully (database='%s').",
            settings.mongodb_db_name,
        )
        try:
            ensure_indexes(get_db())
        except Exception as exc:
            logger.error(
                "Failed to ensure MongoDB indexes: %s",
                type(exc).__name__,
            )
    else:
        logger.warning(
            "MongoDB is NOT reachable at startup (%s). "
            "No fallback database is configured; /api/health will report 503 until MongoDB is available.",
            err or "unknown",
        )

    # Load pre-trained ML model once at startup.
    # Falls back to rules-only detection if no model artifact exists.
    ml_classifier.load()

    try:
        yield
    finally:
        close_db()


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI-Powered Cybersecurity Threat Detection and Intelligence Platform.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=[
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "OPTIONS",
        ],
       allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    register_exception_handlers(app)

    app.include_router(health_router, prefix="/api")
    app.include_router(auth_router, prefix="/api")
    app.include_router(profile_router, prefix="/api")
    app.include_router(scans_router, prefix="/api")
    app.include_router(qr_router, prefix="/api")
    app.include_router(dashboard_router, prefix="/api")
    app.include_router(anomaly_router, prefix="/api")

    return app


app = create_app()
