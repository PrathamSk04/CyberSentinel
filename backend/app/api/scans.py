from typing import Any

from fastapi import APIRouter, Depends, Request
from pymongo.database import Database

from app.api.deps import get_database, verify_csrf
from app.core.rate_limit import get_client_ip, rate_limiter
from app.schemas.scan import MessageScanRequest, ScanResultResponse, UrlScanRequest
from app.services.scan_service import execute_message_scan, execute_url_scan

router = APIRouter(prefix="/scan", tags=["scanner"])


@router.post("/message", response_model=ScanResultResponse)
def scan_message_endpoint(
    payload: MessageScanRequest,
    request: Request,
    user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> ScanResultResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"scan_msg:user:{user['_id']}", max_requests=40, window_seconds=300)
    rate_limiter.check(f"scan_msg:ip:{ip}", max_requests=60, window_seconds=300)
    return execute_message_scan(db, user_id=str(user["_id"]), payload=payload)


@router.post("/url", response_model=ScanResultResponse)
def scan_url_endpoint(
    payload: UrlScanRequest,
    request: Request,
    user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> ScanResultResponse:
    ip = get_client_ip(request)
    rate_limiter.check(f"scan_url:user:{user['_id']}", max_requests=50, window_seconds=300)
    rate_limiter.check(f"scan_url:ip:{ip}", max_requests=80, window_seconds=300)
    return execute_url_scan(db, user_id=str(user["_id"]), payload=payload)
