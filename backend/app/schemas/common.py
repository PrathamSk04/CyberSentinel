from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class ErrorResponse(BaseModel):
    error: str
    status_code: int


class MessageResponse(BaseModel):
    message: str


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str
    version: str
    environment: str
    database_engine: Literal["mongodb"]
    database_status: Literal["connected", "disconnected"]
    database_error: str | None = None
    collections_ready: bool
    timestamp: datetime
