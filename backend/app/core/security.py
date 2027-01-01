import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Response

from app.core.config import get_settings

SESSION_COOKIE_NAME = "cs_session"
CSRF_COOKIE_NAME = "cs_csrf"

SESSION_TTL_HOURS = 24 * 7  # 7 days
OTP_TTL_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 60
PENDING_AUTH_TTL_MINUTES = 15
RESET_TOKEN_TTL_MINUTES = 10

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
)

# Precomputed dummy hash so missing-user / Google-only logins still run Argon2 verification
_DUMMY_PASSWORD_HASH = _password_hasher.hash("CyberSentinel-Dummy-Password-Check!9")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _require_signing_secret() -> bytes:
    secret = get_settings().session_secret
    if not secret or len(secret) < 16:
        raise RuntimeError(
            "SESSION_SECRET must be set in backend/.env (minimum 16 characters, recommended 32+)."
        )
    return secret.encode("utf-8")


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    target = password_hash if password_hash else _DUMMY_PASSWORD_HASH
    try:
        matched = _password_hasher.verify(target, password)
        return matched if password_hash else False
    except (VerifyMismatchError, InvalidHashError):
        return False


def generate_otp() -> str:
    """Cryptographically secure 6-digit OTP (zero-padded)."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp: str, email: str, purpose: str) -> str:
    """HMAC-SHA256 hash bound to email and purpose using SESSION_SECRET."""
    key = _require_signing_secret()
    payload = f"{purpose}:{email.lower()}:{otp}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_otp_hash(otp: str, email: str, purpose: str, stored_hash: str) -> bool:
    computed = hash_otp(otp, email, purpose)
    return hmac.compare_digest(computed, stored_hash)


def generate_secure_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked_local = local[0] + "*" if local else "*"
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"


def set_auth_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    settings = get_settings()
    max_age = int(timedelta(hours=SESSION_TTL_HOURS).total_seconds())
    secure = settings.is_production

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="none",
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        httponly=False,  # Readable by frontend JS to echo in X-CSRF-Token
        secure=secure,
        samesite="none",
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    secure = settings.is_production
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite="none",
        path="/",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        httponly=False,
        secure=secure,
        samesite="none",
        path="/",
    )
