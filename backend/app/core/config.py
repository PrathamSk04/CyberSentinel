from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded strictly from environment variables / backend/.env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = "CyberSentinel"
    app_version: str = "0.2.0"
    frontend_url: str = "http://localhost:5173"
    session_secret: str = Field(default="", repr=False)

    # MongoDB (ONLY supported database)
    mongodb_uri: str = Field(default="mongodb://localhost:27017", repr=False)
    mongodb_db_name: str = "cybersentinel"
    mongodb_server_selection_timeout_ms: int = 3000

    # Google OAuth (Phase 3)
    google_client_id: str = ""

    # Gmail SMTP (Phase 3)
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = Field(default="", repr=False)

    # Retention & operational limits
    scan_retention_days: int = Field(default=90, ge=1, le=3650)
    max_qr_upload_mb: int = Field(default=5, ge=1, le=20)
    threatpulse_refresh_hours: int = Field(default=6, ge=1, le=168)

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def cors_origins(self) -> list[str]:
        origins = [self.frontend_url.rstrip("/")]
        if self.app_env == "development":
            for local in ("http://localhost:5173", "http://127.0.0.1:5173"):
                if local not in origins:
                    origins.append(local)
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()
