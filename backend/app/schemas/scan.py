from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.detection.risk_contract import DetectionMethod, RiskLevel, SeverityLevel


class MessageScanRequest(BaseModel):
    message: str = Field(min_length=1, max_length=15000)
    subject: str | None = Field(default=None, max_length=300)
    sender: str | None = Field(default=None, max_length=300)

    @field_validator("message")
    @classmethod
    def check_message(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Please enter a message or email to analyze.")
        return cleaned

    @field_validator("subject", "sender")
    @classmethod
    def normalize_optional(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class UrlScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or " " in cleaned:
            raise ValueError("Please enter a valid single URL without spaces.")
        return cleaned


class UrlComponentsSchema(BaseModel):
    original_url: str
    normalized_url: str
    scheme: str
    userinfo: str | None = None
    host: str
    subdomain: str
    domain: str
    tld: str
    registrable_domain: str
    port: int | None = None
    path: str
    query: str
    fragment: str
    is_https: bool
    is_ip_host: bool


class EmbeddedUrlReportSchema(BaseModel):
    url: str
    risk_score: int
    risk_level: RiskLevel
    risk_label: str
    summary: str
    components: UrlComponentsSchema
    evidence_count: int


class EvidenceItemSchema(BaseModel):
    id: str
    category: str
    title: str
    method: DetectionMethod
    severity: SeverityLevel
    weight: int
    explanation: str
    recommendation: str
    matched_text: str | None = None
    start: int | None = None
    end: int | None = None
    field: Literal["message", "subject", "sender", "url", "qr"] = "message"
    is_model_assessment: bool = False


class ScanResultResponse(BaseModel):
    scan_id: str
    scan_type: Literal["message", "url", "qr"]
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_label: str
    summary: str
    evidence: list[EvidenceItemSchema]
    recommendations: list[str]
    extracted_urls: list[str]
    url_components: UrlComponentsSchema | None = None
    url_reports: list[EmbeddedUrlReportSchema] = []
    score_breakdown: dict[str, int]
    ml_status: str
    ml_prediction: dict[str, Any] | None = None
    model_version: str
    disclaimer: str
    original_message: str | None = None
    original_subject: str | None = None
    original_sender: str | None = None
    created_at: datetime
