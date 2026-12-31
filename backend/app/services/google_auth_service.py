import logging
from dataclasses import dataclass

from fastapi import HTTPException, status
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

from app.core.config import get_settings

logger = logging.getLogger("cybersentinel.google_auth")

VALID_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


@dataclass(frozen=True)
class VerifiedGoogleIdentity:
    sub: str
    email: str
    full_name: str


def verify_google_id_token(token: str) -> VerifiedGoogleIdentity:
    """Independently verify a Google Identity Services ID token.

    Validates signature, audience, issuer, expiry, email_verified, and @gmail.com domain.
    Never logs raw tokens.
    """
    settings = get_settings()
    if not settings.google_client_id:
        logger.error("GOOGLE_CLIENT_ID is not configured in backend/.env.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google Sign-In is not configured on the server.",
        )

    try:
        claims = google_id_token.verify_oauth2_token(
            token,
            google_requests.Request(),
            audience=settings.google_client_id,
        )
    except ValueError:
        logger.warning("Rejected invalid Google ID token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google sign-in token is invalid or expired.",
        )
    except Exception as exc:
        logger.error("Google token verification error: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to verify Google sign-in right now. Please try again.",
        )

    issuer = claims.get("iss")
    if issuer not in VALID_ISSUERS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Google token issuer.",
        )

    if not claims.get("email_verified"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your Google account email must be verified.",
        )

    email = str(claims.get("email", "")).strip().lower()
    if not email.endswith("@gmail.com"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only verified Gmail accounts ending in @gmail.com are allowed.",
        )

    sub = str(claims.get("sub", "")).strip()
    if not sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google token is missing a valid account identifier.",
        )

    full_name = str(claims.get("name", "")).strip() or email.split("@")[0]
    full_name = " ".join(full_name.split())[:120]

    return VerifiedGoogleIdentity(sub=sub, email=email, full_name=full_name)
