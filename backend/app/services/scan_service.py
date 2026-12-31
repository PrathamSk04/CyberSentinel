from dataclasses import asdict
from typing import Any

from fastapi import HTTPException, status
from pymongo.database import Database

from app.core.database import Collections
from app.core.security import generate_secure_token, utcnow
from app.detection.message_scanner import scan_message
from app.detection.risk_contract import UnifiedScanResult
from app.detection.url_detector import analyze_url
from app.schemas.scan import (
    EmbeddedUrlReportSchema,
    EvidenceItemSchema,
    MessageScanRequest,
    ScanResultResponse,
    UrlComponentsSchema,
    UrlScanRequest,
)


def _persist_scan(
    db: Database,
    *,
    user_id: str,
    result: UnifiedScanResult,
    original_input: str,
    extracted_content: dict[str, Any],
) -> tuple[str, Any]:
    """Store a successfully completed scan in MongoDB (never called on failed scans)."""
    scan_id = generate_secure_token()
    now = utcnow()
    evidence_dicts = [asdict(item) for item in result.evidence]

    doc = {
        "_id": scan_id,
        "user_id": user_id,
        "scan_type": result.scan_type,
        "original_input": original_input,
        "extracted_content": extracted_content,
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
        "detection_summary": result.summary,
        "detection_details": {
            "risk_label": result.risk_label,
            "evidence": evidence_dicts,
            "recommendations": result.recommendations,
            "score_breakdown": result.score_breakdown,
            "ml_status": result.ml_status,
            "ml_prediction": result.ml_prediction,
            "url_components": result.url_components,
            "url_reports": result.url_reports,
            "disclaimer": result.disclaimer,
        },
        "model_version": result.model_version,
        "created_at": now,
    }
    db[Collections.SCANS].insert_one(doc)
    return scan_id, now


def execute_message_scan(
    db: Database,
    *,
    user_id: str,
    payload: MessageScanRequest,
) -> ScanResultResponse:
    """Analyze message/email content and embedded URLs; persist only completed scans."""
    result = scan_message(
        message=payload.message,
        subject=payload.subject,
        sender=payload.sender,
    )

    extracted_content = {
        "subject": payload.subject,
        "sender": payload.sender,
        "extracted_urls": result.extracted_urls,
    }
    scan_id, created_at = _persist_scan(
        db,
        user_id=user_id,
        result=result,
        original_input=payload.message,
        extracted_content=extracted_content,
    )

    return ScanResultResponse(
        scan_id=scan_id,
        scan_type="message",
        risk_score=result.risk_score,
        risk_level=result.risk_level,
        risk_label=result.risk_label,
        summary=result.summary,
        evidence=[EvidenceItemSchema(**asdict(item)) for item in result.evidence],
        recommendations=result.recommendations,
        extracted_urls=result.extracted_urls,
        url_reports=[EmbeddedUrlReportSchema(**r) for r in result.url_reports],
        score_breakdown=result.score_breakdown,
        ml_status=result.ml_status,
        ml_prediction=result.ml_prediction,
        model_version=result.model_version,
        disclaimer=result.disclaimer,
        original_message=payload.message,
        original_subject=payload.subject,
        original_sender=payload.sender,
        created_at=created_at,
    )


def execute_url_scan(
    db: Database,
    *,
    user_id: str,
    payload: UrlScanRequest,
) -> ScanResultResponse:
    """Perform local static URL analysis (never visits/fetches) and persist on success."""
    try:
        result, components = analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    comp_dict = asdict(components)
    result.url_components = comp_dict

    scan_id, created_at = _persist_scan(
        db,
        user_id=user_id,
        result=result,
        original_input=payload.url,
        extracted_content={"registrable_domain": components.registrable_domain},
    )

    return ScanResultResponse(
        scan_id=scan_id,
        scan_type="url",
        risk_score=result.risk_score,
        risk_level=result.risk_level,
        risk_label=result.risk_label,
        summary=result.summary,
        evidence=[EvidenceItemSchema(**asdict(item)) for item in result.evidence],
        recommendations=result.recommendations,
        extracted_urls=result.extracted_urls,
        url_components=UrlComponentsSchema(**comp_dict),
        score_breakdown=result.score_breakdown,
        ml_status=result.ml_status,
        ml_prediction=result.ml_prediction,
        model_version=result.model_version,
        disclaimer=result.disclaimer,
        created_at=created_at,
    )
