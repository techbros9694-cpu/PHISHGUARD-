"""API v1 URL scanning endpoint."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.schemas.url_scan import UrlScanRequest, UrlScanResponse
from app.services.url_scanner import InvalidURLError, scan_url

router = APIRouter(prefix="/scan", tags=["URL Scan"])


@router.post(
    "/url",
    response_model=UrlScanResponse,
    summary="Statically analyze a URL for phishing indicators",
    description=(
        "Validates and normalizes a URL, then applies explainable static heuristics. "
        "The submitted URL is never visited, resolved, or downloaded."
    ),
)
def scan_url_endpoint(payload: UrlScanRequest) -> UrlScanResponse:
    try:
        result = scan_url(payload.url)
    except InvalidURLError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": exc.code, "message": exc.message},
        ) from exc
    return UrlScanResponse.from_result(result)
