
"""Pydantic schemas for individual anomaly detection reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class AnomalyFactor(BaseModel):
    """One explainable factor of the anomaly score."""

    metric: Literal[
        "scanning_frequency",
        "high_risk_scan_proportion",
        "scan_type_distribution",
    ]

    baseline: dict[str, Any]
    current: dict[str, Any]

    deviation_score: float = Field(
        ge=0.0,
        le=1.0,
        description="Normalized deviation in [0, 1].",
    )

    contribution: float = Field(
        ge=0.0,
        le=100.0,
        description="Contribution to the overall anomaly score.",
    )

    explanation: str

    @field_validator("deviation_score")
    @classmethod
    def validate_deviation_score(cls, value: float) -> float:
        return max(0.0, min(1.0, value))

    @field_validator("contribution")
    @classmethod
    def validate_contribution(cls, value: float) -> float:
        return max(0.0, min(100.0, value))


class IndividualAnomalyReport(BaseModel):
    """Full anomaly report or insufficient-data response."""

    user_id: str

    anomaly_score: float | None = Field(
        default=None,
        ge=0.0,
        le=100.0,
    )

    anomaly_level: Literal[
        "normal",
        "moderate",
        "high",
        "insufficient_data",
    ]

    baseline_eligible: bool

    factors: list[AnomalyFactor] = Field(default_factory=list)

    explanation: str | None = None


class InsufficientDataResponse(BaseModel):
    """Explicit insufficient-data response."""

    user_id: str

    anomaly_score: None = Field(
        default=None,
        description="Always None.",
    )

    anomaly_level: Literal["insufficient_data"] = "insufficient_data"

    explanation: str
