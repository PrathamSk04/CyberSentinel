from dataclasses import dataclass, field
from typing import Literal

RiskLevel = Literal["no_strong_warning_signs", "suspicious", "likely_scam"]
DetectionMethod = Literal["rule_based", "ml_based", "sender_check", "url_analysis"]
SeverityLevel = Literal["low", "medium", "high"]

# Documented heuristic thresholds (0–100 scale, NOT statistically calibrated fraud probabilities)
SUSPICIOUS_THRESHOLD = 30
LIKELY_SCAM_THRESHOLD = 65

RISK_LABELS: dict[RiskLevel, str] = {
    "no_strong_warning_signs": "No strong warning signs",
    "suspicious": "Suspicious",
    "likely_scam": "Likely a scam",
}

NOT_PROVEN_SAFE_DISCLAIMER = (
    "This score is a heuristic indicator, not a guaranteed probability of fraud. "
    "Even when no strong warning signs are found, the content is NOT proven safe — "
    "always verify sensitive requests through official channels."
)


def classify_risk_score(score: int) -> RiskLevel:
    bounded = max(0, min(100, int(round(score))))
    if bounded >= LIKELY_SCAM_THRESHOLD:
        return "likely_scam"
    if bounded >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "no_strong_warning_signs"


@dataclass(frozen=True)
class EvidenceItem:
    """Single verifiable detection indicator tied to real input evidence."""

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


@dataclass
class UnifiedScanResult:
    scan_type: Literal["message", "url", "qr"]
    risk_score: int
    risk_level: RiskLevel
    risk_label: str
    summary: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)
    url_components: dict | None = None
    url_reports: list[dict] = field(default_factory=list)
    score_breakdown: dict[str, int] = field(default_factory=dict)
    ml_status: str = "not_trained"
    ml_prediction: dict | None = None
    model_version: str = "rules-only-v1"
    disclaimer: str = NOT_PROVEN_SAFE_DISCLAIMER
