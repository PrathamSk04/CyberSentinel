import logging
from typing import Any

from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.database import Database

from app.core.database import Collections

logger = logging.getLogger("cybersentinel.indexes")


def get_index_specs() -> dict[str, list[IndexModel]]:
    """Declarative MongoDB index specifications for all CyberSentinel collections.

    Using MongoDB partialFilterExpression for nullable unique fields (google_sub,
    reset_token_hash) ensures multiple null/absent documents do not conflict.
    TTL indexes (expireAfterSeconds=0) automatically remove expired temporary records.
    """
    return {
        Collections.USERS: [
            IndexModel([("username_lower", ASCENDING)], unique=True, name="uq_users_username_lower"),
            IndexModel([("email", ASCENDING)], unique=True, name="uq_users_email"),
            IndexModel(
                [("google_sub", ASCENDING)],
                unique=True,
                partialFilterExpression={"google_sub": {"$type": "string"}},
                name="uq_users_google_sub",
            ),
        ],
        Collections.PENDING_AUTH: [
            IndexModel([("email", ASCENDING), ("purpose", ASCENDING)], name="idx_pending_email_purpose"),
            IndexModel([("expires_at", ASCENDING)], expireAfterSeconds=0, name="ttl_pending_expires_at"),
        ],
        Collections.OTP_CODES: [
            IndexModel(
                [
                    ("email", ASCENDING),
                    ("purpose", ASCENDING),
                    ("is_used", ASCENDING),
                    ("expires_at", ASCENDING),
                ],
                name="idx_otp_lookup",
            ),
            IndexModel([("pending_auth_id", ASCENDING)], name="idx_otp_pending_auth_id"),
            IndexModel(
                [("reset_token_hash", ASCENDING)],
                unique=True,
                partialFilterExpression={"reset_token_hash": {"$type": "string"}},
                name="uq_otp_reset_token_hash",
            ),
            IndexModel([("expires_at", ASCENDING)], expireAfterSeconds=0, name="ttl_otp_expires_at"),
        ],
        Collections.SESSIONS: [
            IndexModel([("token_hash", ASCENDING)], unique=True, name="uq_sessions_token_hash"),
            IndexModel([("user_id", ASCENDING)], name="idx_sessions_user_id"),
            IndexModel([("expires_at", ASCENDING)], expireAfterSeconds=0, name="ttl_sessions_expires_at"),
        ],
        Collections.SCANS: [
            IndexModel([("user_id", ASCENDING), ("created_at", DESCENDING)], name="idx_scans_user_created"),
            IndexModel(
                [
                    ("user_id", ASCENDING),
                    ("scan_type", ASCENDING),
                    ("risk_level", ASCENDING),
                    ("created_at", DESCENDING),
                ],
                name="idx_scans_user_filter",
            ),
        ],
        Collections.THREAT_ITEMS: [
            IndexModel([("content_hash", ASCENDING)], unique=True, name="uq_threat_content_hash"),
            IndexModel(
                [("category", ASCENDING), ("published_at", DESCENDING)],
                name="idx_threat_category_published",
            ),
            IndexModel([("fetched_at", DESCENDING)], name="idx_threat_fetched_at"),
        ],
    }


def ensure_indexes(db: Database) -> dict[str, list[str]]:
    """Idempotently create all required MongoDB indexes and return created names."""
    specs = get_index_specs()
    result: dict[str, list[str]] = {}
    for collection_name, indexes in specs.items():
        created = db[collection_name].create_indexes(indexes)
        result[collection_name] = created
        logger.info("Ensured %d index(es) on collection '%s'.", len(created), collection_name)
    return result


def summarize_indexes(db: Database) -> dict[str, Any]:
    """Return index counts per collection (read-only metadata, no user data)."""
    summary: dict[str, Any] = {}
    existing = set(db.list_collection_names())
    for name in Collections.ALL:
        if name in existing:
            summary[name] = sorted(db[name].index_information().keys())
        else:
            summary[name] = []
    return summary
