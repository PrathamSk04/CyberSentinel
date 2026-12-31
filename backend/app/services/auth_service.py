from datetime import timedelta
from typing import Any

from fastapi import HTTPException, status
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.database import Collections
from app.core.security import (
    PENDING_AUTH_TTL_MINUTES,
    SESSION_TTL_HOURS,
    generate_secure_token,
    hash_password,
    hash_token,
    mask_email,
    utcnow,
    verify_password,
)
from app.schemas.auth import (
    ForgotPasswordRequest,
    GoogleAuthChallengeResponse,
    GoogleAuthRequest,
    LoginRequest,
    OtpPendingResponse,
    RegisterRequest,
    ResendOtpRequest,
    ResetPasswordRequest,
    UserPublic,
    VerifyGoogleOtpRequest,
    VerifyRegistrationOtpRequest,
    VerifyResetOtpRequest,
    VerifyResetOtpResponse,
)
from app.services.email_service import send_otp_email
from app.services.google_auth_service import verify_google_id_token
from app.services.otp_service import consume_reset_token, issue_otp, verify_and_consume_otp


def serialize_user(doc: dict[str, Any]) -> UserPublic:
    settings = get_settings()
    return UserPublic(
        id=str(doc["_id"]),
        full_name=doc["full_name"],
        username=doc["username"],
        email=doc["email"],
        role=doc.get("role", "user"),
        is_verified=bool(doc.get("is_verified", True)),
        preferred_language=doc.get("preferred_language", "en"),
        has_password=bool(doc.get("password_hash")),
        has_google=bool(doc.get("google_sub")),
        scan_retention_days=settings.scan_retention_days,
        created_at=doc["created_at"],
    )


def create_session(db: Database, user_id: str) -> tuple[str, str]:
    """Create a server-side session storing only SHA-256 hashes. Returns (session_token, csrf_token)."""
    now = utcnow()
    session_token = generate_secure_token()
    csrf_token = generate_secure_token()
    db[Collections.SESSIONS].insert_one(
        {
            "user_id": user_id,
            "token_hash": hash_token(session_token),
            "csrf_token_hash": hash_token(csrf_token),
            "expires_at": now + timedelta(hours=SESSION_TTL_HOURS),
            "created_at": now,
            "revoked_at": None,
        }
    )
    return session_token, csrf_token


def revoke_session_by_hash(db: Database, token_hash: str) -> None:
    db[Collections.SESSIONS].update_one(
        {"token_hash": token_hash, "revoked_at": None},
        {"$set": {"revoked_at": utcnow()}},
    )


def revoke_all_user_sessions(db: Database, user_id: str) -> None:
    db[Collections.SESSIONS].update_many(
        {"user_id": user_id, "revoked_at": None},
        {"$set": {"revoked_at": utcnow()}},
    )


def _send_otp_or_rollback(
    db: Database,
    *,
    email: str,
    otp: str,
    purpose: str,
    language: str,
) -> None:
    """Dispatch OTP email; if SMTP fails, remove the newly stored OTP so cooldown doesn't trap the user."""
    try:
        send_otp_email(email, otp, purpose, language)
    except HTTPException:
        db[Collections.OTP_CODES].delete_many(
            {"email": email.strip().lower(), "purpose": purpose, "is_used": False}
        )
        raise


def start_registration(db: Database, payload: RegisterRequest) -> OtpPendingResponse:
    email = payload.email.lower()
    username_lower = payload.username.lower()

    if db[Collections.USERS].find_one({"email": email}, {"_id": 1}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this Gmail address already exists.",
        )
    if db[Collections.USERS].find_one({"username_lower": username_lower}, {"_id": 1}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This username is already taken. Please choose another.",
        )

    now = utcnow()
    # Replace any previous pending registration for this email
    db[Collections.PENDING_AUTH].delete_many({"email": email, "purpose": "registration"})

    pending_id = generate_secure_token()
    db[Collections.PENDING_AUTH].insert_one(
        {
            "_id": pending_id,
            "purpose": "registration",
            "email": email,
            "full_name": payload.full_name,
            "username": payload.username,
            "username_lower": username_lower,
            "password_hash": hash_password(payload.password),
            "google_sub": None,
            "existing_user_id": None,
            "needs_username": False,
            "preferred_language": payload.preferred_language,
            "expires_at": now + timedelta(minutes=PENDING_AUTH_TTL_MINUTES),
            "created_at": now,
        }
    )

    otp = issue_otp(
        db,
        email=email,
        purpose="registration",
        pending_auth_id=pending_id,
        enforce_cooldown=True,
    )
    _send_otp_or_rollback(
        db,
        email=email,
        otp=otp,
        purpose="registration",
        language=payload.preferred_language,
    )

    return OtpPendingResponse(
        message="A 6-digit verification code has been sent to your Gmail address.",
        masked_email=mask_email(email),
    )


def complete_registration(db: Database, payload: VerifyRegistrationOtpRequest) -> dict[str, Any]:
    email = payload.email.lower()
    pending = db[Collections.PENDING_AUTH].find_one(
        {"email": email, "purpose": "registration"},
        sort=[("created_at", -1)],
    )
    if not pending or pending["expires_at"] <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Registration session expired. Please register again.",
        )

    verify_and_consume_otp(
        db,
        email=email,
        purpose="registration",
        otp=payload.otp,
        pending_auth_id=pending["_id"],
    )

    now = utcnow()
    user_doc: dict[str, Any] = {
        "_id": generate_secure_token(),
        "full_name": pending["full_name"],
        "username": pending["username"],
        "username_lower": pending["username_lower"],
        "email": email,
        "google_sub": None,
        "password_hash": pending["password_hash"],
        "role": "user",
        "is_verified": True,
        "preferred_language": pending.get("preferred_language", "en"),
        "created_at": now,
        "updated_at": now,
    }
    try:
        db[Collections.USERS].insert_one(user_doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="That Gmail address or username was just registered. Please try again.",
        )

    db[Collections.PENDING_AUTH].delete_many({"email": email, "purpose": "registration"})
    return user_doc


def login_with_password(db: Database, payload: LoginRequest) -> dict[str, Any]:
    email = payload.email.lower()
    user = db[Collections.USERS].find_one({"email": email})
    stored_hash = user.get("password_hash") if user else None

    # Always run Argon2 verification to keep response timing consistent
    valid = verify_password(payload.password, stored_hash)
    if not user or not valid or not user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Gmail address or password.",
        )
    return user


def start_google_auth(db: Database, payload: GoogleAuthRequest) -> GoogleAuthChallengeResponse:
    identity = verify_google_id_token(payload.id_token)
    email = identity.email

    existing_by_sub = db[Collections.USERS].find_one({"google_sub": identity.sub})
    existing_user_id: str | None = None
    needs_username = True
    language = payload.preferred_language

    if existing_by_sub:
        existing_user_id = str(existing_by_sub["_id"])
        needs_username = False
        language = existing_by_sub.get("preferred_language", payload.preferred_language)
    else:
        # Safe account-linking rule: NEVER auto-link solely because emails match
        existing_by_email = db[Collections.USERS].find_one({"email": email}, {"_id": 1})
        if existing_by_email:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "An account already exists with this Gmail address using password sign-in. "
                    "Please sign in with your password or use Forgot Password. "
                    "CyberSentinel does not automatically merge accounts by email."
                ),
            )

    now = utcnow()
    db[Collections.PENDING_AUTH].delete_many({"email": email, "purpose": "google_otp"})

    challenge_id = generate_secure_token()
    db[Collections.PENDING_AUTH].insert_one(
        {
            "_id": challenge_id,
            "purpose": "google_otp",
            "email": email,
            "full_name": identity.full_name,
            "username": None,
            "username_lower": None,
            "password_hash": None,
            "google_sub": identity.sub,
            "existing_user_id": existing_user_id,
            "needs_username": needs_username,
            "preferred_language": language,
            "expires_at": now + timedelta(minutes=PENDING_AUTH_TTL_MINUTES),
            "created_at": now,
        }
    )

    otp = issue_otp(
        db,
        email=email,
        purpose="google_otp",
        user_id=existing_user_id,
        pending_auth_id=challenge_id,
        enforce_cooldown=True,
    )
    _send_otp_or_rollback(
        db,
        email=email,
        otp=otp,
        purpose="google_otp",
        language=language,
    )

    return GoogleAuthChallengeResponse(
        message="Google verified your account. Enter the separate CyberSentinel OTP sent to your Gmail.",
        challenge_id=challenge_id,
        masked_email=mask_email(email),
        needs_username=needs_username,
        suggested_full_name=identity.full_name if needs_username else None,
    )


def complete_google_otp(db: Database, payload: VerifyGoogleOtpRequest) -> dict[str, Any]:
    pending = db[Collections.PENDING_AUTH].find_one(
        {"_id": payload.challenge_id, "purpose": "google_otp"}
    )
    if not pending or pending["expires_at"] <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Google verification session expired. Please continue with Google again.",
        )

    # Validate & check uniqueness of username BEFORE consuming OTP for first-time users
    chosen_username: str | None = None
    if pending.get("needs_username"):
        if not payload.username:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Please choose a unique username to complete your first-time Google registration.",
            )
        if db[Collections.USERS].find_one({"username_lower": payload.username.lower()}, {"_id": 1}):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This username is already taken. Please choose another username.",
            )
        chosen_username = payload.username

    verify_and_consume_otp(
        db,
        email=pending["email"],
        purpose="google_otp",
        otp=payload.otp,
        pending_auth_id=pending["_id"],
    )

    if pending.get("existing_user_id"):
        user = db[Collections.USERS].find_one({"_id": pending["existing_user_id"]})
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Associated account was not found.",
            )
        db[Collections.PENDING_AUTH].delete_one({"_id": pending["_id"]})
        return user

    now = utcnow()
    user_doc: dict[str, Any] = {
        "_id": generate_secure_token(),
        "full_name": pending["full_name"],
        "username": chosen_username,
        "username_lower": chosen_username.lower(),
        "email": pending["email"],
        "google_sub": pending["google_sub"],
        "password_hash": None,  # Google-only account
        "role": "user",
        "is_verified": True,
        "preferred_language": pending.get("preferred_language", "en"),
        "created_at": now,
        "updated_at": now,
    }
    try:
        db[Collections.USERS].insert_one(user_doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This Gmail address or username is already registered.",
        )

    db[Collections.PENDING_AUTH].delete_one({"_id": pending["_id"]})
    return user_doc


def resend_otp(db: Database, payload: ResendOtpRequest) -> OtpPendingResponse:
    if payload.purpose == "google_otp":
        pending = db[Collections.PENDING_AUTH].find_one(
            {"_id": payload.challenge_id, "purpose": "google_otp"}
        )
        if not pending or pending["expires_at"] <= utcnow():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Verification session expired. Please restart Google Sign-In.",
            )
        otp = issue_otp(
            db,
            email=pending["email"],
            purpose="google_otp",
            user_id=pending.get("existing_user_id"),
            pending_auth_id=pending["_id"],
            enforce_cooldown=True,
        )
        _send_otp_or_rollback(
            db,
            email=pending["email"],
            otp=otp,
            purpose="google_otp",
            language=pending.get("preferred_language", payload.preferred_language),
        )
        return OtpPendingResponse(
            message="A new verification code has been sent to your Gmail address.",
            masked_email=mask_email(pending["email"]),
        )

    email = payload.email.lower()  # guaranteed by validator
    if payload.purpose == "registration":
        pending = db[Collections.PENDING_AUTH].find_one(
            {"email": email, "purpose": "registration"}
        )
        if not pending or pending["expires_at"] <= utcnow():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active registration found for this email. Please register again.",
            )
        otp = issue_otp(
            db,
            email=email,
            purpose="registration",
            pending_auth_id=pending["_id"],
            enforce_cooldown=True,
        )
        _send_otp_or_rollback(
            db,
            email=email,
            otp=otp,
            purpose="registration",
            language=pending.get("preferred_language", payload.preferred_language),
        )
        return OtpPendingResponse(
            message="A new verification code has been sent to your Gmail address.",
            masked_email=mask_email(email),
        )

    # password_reset: avoid account enumeration
    user = db[Collections.USERS].find_one({"email": email, "is_verified": True})
    if user:
        otp = issue_otp(
            db,
            email=email,
            purpose="password_reset",
            user_id=str(user["_id"]),
            enforce_cooldown=True,
        )
        _send_otp_or_rollback(
            db,
            email=email,
            otp=otp,
            purpose="password_reset",
            language=user.get("preferred_language", payload.preferred_language),
        )
    return OtpPendingResponse(
        message="If an eligible account exists for this Gmail address, a new code has been sent.",
        masked_email=mask_email(email),
    )


def start_forgot_password(db: Database, payload: ForgotPasswordRequest) -> OtpPendingResponse:
    email = payload.email.lower()
    user = db[Collections.USERS].find_one({"email": email, "is_verified": True})

    if user:
        otp = issue_otp(
            db,
            email=email,
            purpose="password_reset",
            user_id=str(user["_id"]),
            enforce_cooldown=True,
        )
        _send_otp_or_rollback(
            db,
            email=email,
            otp=otp,
            purpose="password_reset",
            language=user.get("preferred_language", payload.preferred_language),
        )

    # Always return identical generic message to prevent account enumeration
    return OtpPendingResponse(
        message="If an eligible account exists for this Gmail address, a reset code has been sent.",
        masked_email=mask_email(email),
    )


def verify_reset_otp(db: Database, payload: VerifyResetOtpRequest) -> VerifyResetOtpResponse:
    _, reset_token = verify_and_consume_otp(
        db,
        email=payload.email,
        purpose="password_reset",
        otp=payload.otp,
        issue_reset_token=True,
    )
    return VerifyResetOtpResponse(
        message="Code verified. You may now set a new password.",
        reset_token=reset_token,
    )


def complete_password_reset(db: Database, payload: ResetPasswordRequest) -> None:
    otp_doc = consume_reset_token(db, payload.reset_token)
    user_id = otp_doc.get("user_id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset session is invalid. Please restart the password reset process.",
        )

    result = db[Collections.USERS].update_one(
        {"_id": user_id},
        {"$set": {"password_hash": hash_password(payload.new_password), "updated_at": utcnow()}},
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found.",
        )

    # Security requirement: revoke all existing sessions after password reset
    revoke_all_user_sessions(db, user_id)
