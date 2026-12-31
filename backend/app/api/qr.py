from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from pymongo.database import Database

from app.api.deps import get_database, verify_csrf
from app.core.config import get_settings
from app.core.rate_limit import get_client_ip, rate_limiter
from app.detection.qr_scanner import scan_qr_code
from app.schemas.scan import EvidenceItemSchema, ScanResultResponse, UrlComponentsSchema
from app.services.scan_service import _persist_scan

router = APIRouter(prefix="/scan", tags=["qr"])

ALLOWED_IMAGE_TYPES = frozenset({"image/png", "image/jpeg", "image/webp"})


@router.post("/qr", response_model=ScanResultResponse)
def scan_qr_endpoint(
    request: Request,
    file: UploadFile = File(...),
    user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> ScanResultResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"scan_qr:user:{user['_id']}", max_requests=20, window_seconds=300)
    rate_limiter.check(f"scan_qr:ip:{ip}", max_requests=30, window_seconds=300)

    if file.content_type and file.content_type.lower() not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Only PNG, JPEG, or WebP images are supported.",
        )

    settings = get_settings()
    max_bytes = settings.max_qr_upload_mb * 1024 * 1024
    img_bytes = file.file.read(max_bytes + 1)
    if not img_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Uploaded QR image is empty.",
        )
    if len(img_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"QR image exceeds maximum size of {settings.max_qr_upload_mb} MB.",
        )

    result = scan_qr_code(img_bytes)

    extracted_content: dict[str, Any] = (
        {"decoded_urls": result.extracted_urls}
        if result.extracted_urls
        else {"decoded_text": result.summary}
    )
    original_input = result.extracted_urls[0] if result.extracted_urls else "QR code scan"

    scan_id, created_at = _persist_scan(
        db,
        user_id=str(user["_id"]),
        result=result,
        original_input=original_input,
        extracted_content=extracted_content,
    )

    url_comp = UrlComponentsSchema(**result.url_components) if result.url_components else None

    return ScanResultResponse(
        scan_id=scan_id,
        scan_type=result.scan_type,
        risk_score=result.risk_score,
        risk_level=result.risk_level,
        risk_label=result.risk_label,
        summary=result.summary,
        evidence=[EvidenceItemSchema(**asdict(item)) for item in result.evidence],
        recommendations=result.recommendations,
        extracted_urls=result.extracted_urls,
        url_components=url_comp,
        score_breakdown=result.score_breakdown,
        ml_status=result.ml_status,
        ml_prediction=result.ml_prediction,
        model_version=result.model_version,
        disclaimer=result.disclaimer,
        created_at=created_at,
    )
