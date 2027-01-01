import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

GMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@gmail\.com$")
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,29}$")
OTP_REGEX = re.compile(r"^\d{6}$")
SPECIAL_CHAR_REGEX = re.compile(r"[!@#$%^&*()_\-+=[\]{};:'\",.<>?/\\|`~]")

LanguageCode = Literal["en", "hi", "mr"]
OtpPurpose = Literal["registration", "google_otp", "password_reset"]


def validate_gmail_address(value: str) -> str:
    cleaned = value.strip().lower()
    if not GMAIL_REGEX.match(cleaned):
        raise ValueError("Only valid Gmail addresses ending in @gmail.com are accepted.")
    return cleaned


def validate_username_value(value: str) -> str:
    cleaned = value.strip()
    if not USERNAME_REGEX.match(cleaned):
        raise ValueError(
            "Username must be 3–30 characters and contain only letters, numbers, '.', '_', or '-'."
        )
    return cleaned


def validate_password_strength(value: str) -> str:
    if len(value) < 8 or len(value) > 64:
        raise ValueError("Password must be between 8 and 64 characters long.")
    if not re.search(r"[A-Z]", value):
        raise ValueError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", value):
        raise ValueError("Password must include at least one lowercase letter.")
    if not re.search(r"\d", value):
        raise ValueError("Password must include at least one digit.")
    if not SPECIAL_CHAR_REGEX.search(value):
        raise ValueError("Password must include at least one special character.")
    return value


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    username: str = Field(min_length=3, max_length=30)
    email: str = Field(max_length=255)
    password: str = Field(min_length=8, max_length=64)
    confirm_password: str = Field(min_length=8, max_length=64)
    preferred_language: LanguageCode = "en"

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        cleaned = " ".join(v.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        return validate_username_value(v)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return validate_gmail_address(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)

    @model_validator(mode="after")
    def passwords_match(self) -> "RegisterRequest":
        if self.password != self.confirm_password:
            raise ValueError("Password and confirm password must match.")
        return self


class OtpPendingResponse(BaseModel):
    message: str
    masked_email: str
    expires_in_seconds: int = 300
    resend_cooldown_seconds: int = 60


class VerifyRegistrationOtpRequest(BaseModel):
    email: str = Field(max_length=255)
    otp: str = Field(min_length=6, max_length=6)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return validate_gmail_address(v)

    @field_validator("otp")
    @classmethod
    def check_otp(cls, v: str) -> str:
        if not OTP_REGEX.match(v.strip()):
            raise ValueError("OTP must be a 6-digit number.")
        return v.strip()


class LoginRequest(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return validate_gmail_address(v)


class GoogleAuthRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=4096)
    preferred_language: LanguageCode = "en"


class GoogleAuthChallengeResponse(BaseModel):
    message: str
    challenge_id: str
    masked_email: str
    needs_username: bool
    suggested_full_name: str | None = None
    expires_in_seconds: int = 300
    resend_cooldown_seconds: int = 60


class VerifyGoogleOtpRequest(BaseModel):
    challenge_id: str = Field(min_length=16, max_length=64)
    otp: str = Field(min_length=6, max_length=6)
    username: str | None = Field(default=None, max_length=30)

    @field_validator("otp")
    @classmethod
    def check_otp(cls, v: str) -> str:
        if not OTP_REGEX.match(v.strip()):
            raise ValueError("OTP must be a 6-digit number.")
        return v.strip()

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str | None) -> str | None:
        if v is None or v.strip() == "":
            return None
        return validate_username_value(v)


class ResendOtpRequest(BaseModel):
    purpose: OtpPurpose
    email: str | None = Field(default=None, max_length=255)
    challenge_id: str | None = Field(default=None, max_length=64)
    preferred_language: LanguageCode = "en"

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str | None) -> str | None:
        if v is None or v.strip() == "":
            return None
        return validate_gmail_address(v)

    @model_validator(mode="after")
    def validate_identifier(self) -> "ResendOtpRequest":
        if self.purpose == "google_otp" and not self.challenge_id:
            raise ValueError("challenge_id is required to resend a Google verification OTP.")
        if self.purpose in ("registration", "password_reset") and not self.email:
            raise ValueError("email is required to resend this OTP.")
        return self


class ForgotPasswordRequest(BaseModel):
    email: str = Field(max_length=255)
    preferred_language: LanguageCode = "en"

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return validate_gmail_address(v)


class VerifyResetOtpRequest(BaseModel):
    email: str = Field(max_length=255)
    otp: str = Field(min_length=6, max_length=6)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return validate_gmail_address(v)

    @field_validator("otp")
    @classmethod
    def check_otp(cls, v: str) -> str:
        if not OTP_REGEX.match(v.strip()):
            raise ValueError("OTP must be a 6-digit number.")
        return v.strip()


class VerifyResetOtpResponse(BaseModel):
    message: str
    reset_token: str
    expires_in_seconds: int = 600


class ResetPasswordRequest(BaseModel):
    reset_token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=8, max_length=64)
    confirm_password: str = Field(min_length=8, max_length=64)

    @field_validator("new_password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)

    @model_validator(mode="after")
    def passwords_match(self) -> "ResetPasswordRequest":
        if self.new_password != self.confirm_password:
            raise ValueError("New password and confirm password must match.")
        return self


class LanguageUpdateRequest(BaseModel):
    preferred_language: LanguageCode


class UserPublic(BaseModel):
    id: str
    full_name: str
    username: str
    email: str
    role: str
    is_verified: bool
    preferred_language: LanguageCode
    has_password: bool
    has_google: bool
    scan_retention_days: int
    created_at: datetime


class AuthSuccessResponse(BaseModel):
    message: str
    user: UserPublic
    csrf_token: str
