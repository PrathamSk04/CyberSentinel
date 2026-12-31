from typing import Any

from fastapi import Depends, HTTPException, Request, status
from pymongo.database import Database

from app.core.database import Collections, get_db
from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    constant_time_equals,
    hash_token,
    utcnow,
)


def get_database() -> Database:
    return get_db()


def get_current_session_and_user(
    request: Request,
    db: Database = Depends(get_database),
) -> tuple[dict[str, Any], dict[str, Any]]:
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_hash = hash_token(session_token)
    session = db[Collections.SESSIONS].find_one(
        {
            "token_hash": token_hash,
            "revoked_at": None,
            "expires_at": {"$gt": utcnow()},
        }
    )
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your session has expired or been revoked. Please sign in again.",
        )

    user = db[Collections.USERS].find_one({"_id": session["user_id"], "is_verified": True})
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is no longer available.",
        )

    return session, user


def get_current_user(
    session_and_user: tuple[dict[str, Any], dict[str, Any]] = Depends(get_current_session_and_user),
) -> dict[str, Any]:
    return session_and_user[1]


def verify_csrf(
    request: Request,
    session_and_user: tuple[dict[str, Any], dict[str, Any]] = Depends(get_current_session_and_user),
) -> dict[str, Any]:
    """Double-submit CSRF check verified against the session's stored csrf_token_hash."""
    session, user = session_and_user
    csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
    csrf_header = request.headers.get("X-CSRF-Token", "")

    if not csrf_cookie or not csrf_header:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing CSRF protection token.",
        )
    if not constant_time_equals(csrf_cookie, csrf_header):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF protection token.",
        )
    if not constant_time_equals(hash_token(csrf_header), session["csrf_token_hash"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token does not match the active session.",
        )
    return user
