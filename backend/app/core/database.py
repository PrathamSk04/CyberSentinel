import logging
from typing import Final

from pymongo import MongoClient
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.core.config import get_settings

logger = logging.getLogger("cybersentinel.database")


class Collections:
    """Canonical MongoDB collection names for CyberSentinel."""

    USERS: Final[str] = "users"
    PENDING_AUTH: Final[str] = "pending_auth"
    OTP_CODES: Final[str] = "otp_codes"
    SESSIONS: Final[str] = "sessions"
    SCANS: Final[str] = "scans"
    THREAT_ITEMS: Final[str] = "threat_items"

    ALL: Final[tuple[str, ...]] = (
        USERS,
        PENDING_AUTH,
        OTP_CODES,
        SESSIONS,
        SCANS,
        THREAT_ITEMS,
    )


_client: MongoClient | None = None


def get_mongo_client() -> MongoClient:
    """Return the singleton PyMongo client (configured for UTC tz-aware datetimes)."""
    global _client
    if _client is None:
        settings = get_settings()
        _client = MongoClient(
            settings.mongodb_uri,
            serverSelectionTimeoutMS=settings.mongodb_server_selection_timeout_ms,
            connectTimeoutMS=settings.mongodb_server_selection_timeout_ms,
            tz_aware=True,
            appname=settings.app_name,
        )
    return _client


def get_db() -> Database:
    """Return the CyberSentinel MongoDB database handle."""
    settings = get_settings()
    return get_mongo_client()[settings.mongodb_db_name]


def ping_db() -> tuple[bool, str | None]:
    """Check live MongoDB connectivity without leaking connection URIs or credentials."""
    try:
        get_mongo_client().admin.command("ping")
        return True, None
    except PyMongoError as exc:
        logger.warning("MongoDB ping failed: %s", type(exc).__name__)
        return False, type(exc).__name__


def close_db() -> None:
    """Close the singleton MongoDB client cleanly on shutdown."""
    global _client
    if _client is not None:
        _client.close()
        _client = None
        logger.info("MongoDB client closed.")
