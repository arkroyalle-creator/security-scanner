"""Thin public HTTP v1 endpoint for HMAC-signed executive PDF report downloads (zero SQLAlchemy)."""

import hashlib
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.config import Settings, get_app_settings
from app.core.rate_limit import RateLimiterProtocol, get_rate_limiter
from app.services.report_service import ReportService, get_report_service

router = APIRouter(prefix="/public/reports", tags=["public-reports"])

_RATE_LIMIT_SCOPE = "public_report_download"
_RATE_LIMIT_WINDOW_SECONDS = 3600


def _extract_requester_ip(request: Request) -> str:
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _hash_ip(raw_ip: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{raw_ip}".encode()).hexdigest()[:32]


@router.get(
    "/download",
    status_code=status.HTTP_200_OK,
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "Integrity-verified executive PDF report via signed share link.",
        }
    },
)
async def download_public_signed_report(
    token: Annotated[str, Query(min_length=1, max_length=2048)],
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    rate_limiter: Annotated[RateLimiterProtocol, Depends(get_rate_limiter)],
    service: Annotated[ReportService, Depends(get_report_service)],
) -> Response:
    """Serve an executive PDF report using a time-bounded HMAC-SHA256 signed download token."""
    ip_hash = _hash_ip(_extract_requester_ip(request), settings.ip_hash_salt)
    decision = await rate_limiter.enforce(
        scope=_RATE_LIMIT_SCOPE,
        identifier=ip_hash,
        limit=settings.public_report_download_rate_limit_per_hour,
        window_seconds=_RATE_LIMIT_WINDOW_SECONDS,
    )

    scan_id, pdf_bytes = await service.download_signed_report_pdf(token=token)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="secscan-report-{scan_id}.pdf"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(decision.reset_after_seconds),
        },
    )
