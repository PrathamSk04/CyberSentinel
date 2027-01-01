
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from pymongo.database import Database

from app.api.deps import get_current_session_and_user, get_current_user, get_database, verify_csrf
from app.core.rate_limit import get_client_ip, rate_limiter
from app.core.security import clear_auth_cookies, set_auth_cookies
from app.schemas.auth import (
    AuthSuccessResponse,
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
from app.schemas.common import MessageResponse
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/register", response_model=OtpPendingResponse, status_code=status.HTTP_200_OK)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> OtpPendingResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"register:ip:{ip}", max_requests=10, window_seconds=300)
    rate_limiter.check(f"register:email:{payload.email}", max_requests=5, window_seconds=300)
    return auth_service.start_registration(db, payload)


@router.post(
    "/verify-registration-otp",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
)
def verify_registration_otp(
    payload: VerifyRegistrationOtpRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> MessageResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"verify_reg:ip:{ip}", max_requests=20, window_seconds=300)
    auth_service.complete_registration(db, payload)
    return MessageResponse(message="Account verified and created successfully. You can now sign in.")


@router.post("/login", response_model=AuthSuccessResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Database = Depends(get_database),
) -> AuthSuccessResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"login:ip:{ip}", max_requests=15, window_seconds=300)
    rate_limiter.check(f"login:email:{payload.email}", max_requests=10, window_seconds=300)

    user = auth_service.login_with_password(db, payload)
    session_token, csrf_token = auth_service.create_session(db, str(user["_id"]))
    set_auth_cookies(response, session_token, csrf_token)

    return AuthSuccessResponse(
        message="Signed in successfully.",
        user=auth_service.serialize_user(user),
        csrf_token=csrf_token,
    )


@router.post("/google", response_model=GoogleAuthChallengeResponse)
def google_sign_in(
    payload: GoogleAuthRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> GoogleAuthChallengeResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"google:ip:{ip}", max_requests=15, window_seconds=300)
    return auth_service.start_google_auth(db, payload)


@router.post("/verify-google-otp", response_model=AuthSuccessResponse)
def verify_google_otp(
    payload: VerifyGoogleOtpRequest,
    request: Request,
    response: Response,
    db: Database = Depends(get_database),
) -> AuthSuccessResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"verify_google:ip:{ip}", max_requests=20, window_seconds=300)

    user = auth_service.complete_google_otp(db, payload)
    session_token, csrf_token = auth_service.create_session(db, str(user["_id"]))
    set_auth_cookies(response, session_token, csrf_token)

    return AuthSuccessResponse(
        message="Verification complete. Signed in successfully.",
        user=auth_service.serialize_user(user),
        csrf_token=csrf_token,
    )


@router.post("/resend-otp", response_model=OtpPendingResponse)
def resend_otp(
    payload: ResendOtpRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> OtpPendingResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"resend:ip:{ip}", max_requests=10, window_seconds=300)
    return auth_service.resend_otp(db, payload)


@router.post("/forgot-password", response_model=OtpPendingResponse)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> OtpPendingResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"forgot:ip:{ip}", max_requests=8, window_seconds=300)
    rate_limiter.check(f"forgot:email:{payload.email}", max_requests=5, window_seconds=300)
    return auth_service.start_forgot_password(db, payload)


@router.post("/verify-reset-otp", response_model=VerifyResetOtpResponse)
def verify_reset_otp(
    payload: VerifyResetOtpRequest,
    request: Request,
    db: Database = Depends(get_database),
) -> VerifyResetOtpResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"verify_reset:ip:{ip}", max_requests=20, window_seconds=300)
    return auth_service.verify_reset_otp(db, payload)


@router.post("/reset-password", response_model=MessageResponse)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    db: Database = Depends(get_database),
) -> MessageResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"reset_pw:ip:{ip}", max_requests=10, window_seconds=300)
    auth_service.complete_password_reset(db, payload)
    clear_auth_cookies(response)
    return MessageResponse(
        message="Password updated successfully. All previous sessions have been signed out."
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    response: Response,
    session_and_user: tuple[dict[str, Any], dict[str, Any]] = Depends(get_current_session_and_user),
    _csrf_user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> MessageResponse:
    session, _ = session_and_user
    auth_service.revoke_session_by_hash(db, session["token_hash"])
    clear_auth_cookies(response)
    return MessageResponse(message="Signed out successfully.")


@router.get("/me", response_model=UserPublic)
def me(user: dict[str, Any] = Depends(get_current_user)) -> UserPublic:
    return auth_service.serialize_user(user)
