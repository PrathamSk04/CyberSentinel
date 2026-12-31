from datetime import timedelta
from typing import Any

from fastapi import HTTPException, status
from pymongo import ReturnDocument
from pymongo.database import Database

from app.core.database import Collections
from app.core.security import (
    OTP_MAX_ATTEMPTS,
    OTP_RESEND_COOLDOWN_SECONDS,
    OTP_TTL_MINUTES,
    RESET_TOKEN_TTL_MINUTES,
    generate_otp,
    generate_secure_token,
    hash_otp,
    hash_token,
    utcnow,
    verify_otp_hash,
)


def _check_resend_cooldown(db: Database, email: str, purpose: str) -> None:
    now = utcnow()
    latest = db[Collections.OTP_CODES].find_one(
        {"email": email, "purpose": purpose},
        sort=[("last_sent_at", -1)],
    )
    if latest and latest.get("last_sent_at"):
        elapsed = (now - latest["last_sent_at"]).total_seconds()
        if elapsed < OTP_RESEND_COOLDOWN_SECONDS:
            wait = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - elapsed))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Please wait {wait} seconds before requesting a new verification code.",
                headers={"Retry-After": str(wait)},
            )


def issue_otp(
    db: Database,
    *,
    email: str,
    purpose: str,
    user_id: str | None = None,
    pending_auth_id: str | None = None,
    enforce_cooldown: bool = True,
) -> str:
    """Invalidate previous unused OTPs for (email, purpose), store a new hashed OTP, return plaintext for email dispatch."""
    normalized_email = email.strip().lower()
    if enforce_cooldown:
        _check_resend_cooldown(db, normalized_email, purpose)

    now = utcnow()
    # Invalidate any previously active OTPs for this email & purpose
    db[Collections.OTP_CODES].update_many(
        {"email": normalized_email, "purpose": purpose, "is_used": False},
        {"$set": {"is_used": True}},
    )

    otp = generate_otp()
    doc: dict[str, Any] = {
        "user_id": user_id,
        "pending_auth_id": pending_auth_id,
        "email": normalized_email,
        "otp_hash": hash_otp(otp, normalized_email, purpose),
        "purpose": purpose,
        "expires_at": now + timedelta(minutes=OTP_TTL_MINUTES),
        "attempts": 0,
        "last_sent_at": now,
        "is_used": False,
        "reset_token_hash": None,
        "created_at": now,
    }
    db[Collections.OTP_CODES].insert_one(doc)
    return otp


def verify_and_consume_otp(
    db: Database,
    *,
    email: str,
    purpose: str,
    otp: str,
    pending_auth_id: str | None = None,
    issue_reset_token: bool = False,
) -> tuple[dict[str, Any], str | None]:
    """Verify an OTP with expiry, attempt-cap, and single-use enforcement.

    Returns (otp_doc, reset_token_if_requested).
    """
    normalized_email = email.strip().lower()
    now = utcnow()
    query: dict[str, Any] = {
        "email": normalized_email,
        "purpose": purpose,
        "is_used": False,
    }
    if pending_auth_id is not None:
        query["pending_auth_id"] = pending_auth_id

    record = db[Collections.OTP_CODES].find_one(query, sort=[("created_at", -1)])
    if not record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification code. Please request a new one.",
        )

    if record["expires_at"] <= now:
        db[Collections.OTP_CODES].update_one({"_id": record["_id"]}, {"$set": {"is_used": True}})
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This verification code has expired. Please request a new one.",
        )

    if record["attempts"] >= OTP_MAX_ATTEMPTS:
        db[Collections.OTP_CODES].update_one({"_id": record["_id"]}, {"$set": {"is_used": True}})
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum verification attempts exceeded. Please request a new code.",
        )

    if not verify_otp_hash(otp, normalized_email, purpose, record["otp_hash"]):
        updated = db[Collections.OTP_CODES].find_one_and_update(
            {"_id": record["_id"], "is_used": False},
            {"$inc": {"attempts": 1}},
            return_document=ReturnDocument.AFTER,
        )
        attempts_used = updated["attempts"] if updated else OTP_MAX_ATTEMPTS
        remaining = max(0, OTP_MAX_ATTEMPTS - attempts_used)
        if remaining == 0:
            db[Collections.OTP_CODES].update_one({"_id": record["_id"]}, {"$set": {"is_used": True}})
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Maximum verification attempts exceeded. Please request a new code.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Incorrect verification code. {remaining} attempt(s) remaining.",
        )

    # Atomically mark OTP used (prevents replay under concurrent requests)
    update_fields: dict[str, Any] = {"is_used": True}
    reset_token: str | None = None
    if issue_reset_token:
        reset_token = generate_secure_token()
        update_fields["reset_token_hash"] = hash_token(reset_token)
        # Keep TTL alive long enough for the user to submit the new password
        update_fields["expires_at"] = now + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)

    consumed = db[Collections.OTP_CODES].find_one_and_update(
        {"_id": record["_id"], "is_used": False},
        {"$set": update_fields},
        return_document=ReturnDocument.AFTER,
    )
    if not consumed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This verification code has already been used.",
        )

    return consumed, reset_token


def consume_reset_token(db: Database, reset_token: str) -> dict[str, Any]:
    """Atomically consume a single-use password reset token."""
    now = utcnow()
    token_hash = hash_token(reset_token)
    doc = db[Collections.OTP_CODES].find_one_and_update(
        {
            "purpose": "password_reset",
            "reset_token_hash": token_hash,
            "expires_at": {"$gt": now},
        },
        {"$set": {"reset_token_hash": None}},
        return_document=ReturnDocument.BEFORE,
    )
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset session is invalid or expired. Please restart the password reset process.",
        )
    return doc
