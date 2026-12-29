"""Thin HTTP v1 controllers for executive PDF Scan Reports (zero SQLAlchemy)."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Response, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.report import ScanReportMetadataResponse
from app.services.report_service import ReportService, get_report_service

router = APIRouter(prefix="/orgs/{org_id}/scans", tags=["reports"])

_VIEWER_ROLES = ("owner", "admin", "member", "viewer")


def _normalize_format(raw: str) -> Literal["pdf", "json", "csv"]:
    if raw == "json":
        return "json"
    if raw == "csv":
        return "csv"
    return "pdf"


@router.get(
    "/{scan_id}/report",
    response_model=ScanReportMetadataResponse,
    status_code=status.HTTP_200_OK,
)
async def get_scan_report_metadata(
    org_id: UUID,
    scan_id: UUID,
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
    service: Annotated[ReportService, Depends(get_report_service)],
) -> ScanReportMetadataResponse:
    """Return generated PDF report metadata and download URL for a tenant scan."""
    report = await service.get_scan_report_metadata(auth, scan_id)
    return ScanReportMetadataResponse(
        id=report.id,
        scan_job_id=report.scan_job_id,
        format=_normalize_format(report.format),
        sha256_hash=report.sha256_hash,
        file_size_bytes=report.file_size_bytes,
        generated_at=report.generated_at,
        download_url=f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.pdf",
    )


@router.get(
    "/{scan_id}/report.pdf",
    status_code=status.HTTP_200_OK,
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "Executive PDF report binary payload.",
        }
    },
)
async def download_scan_report_pdf(
    scan_id: UUID,
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
    service: Annotated[ReportService, Depends(get_report_service)],
) -> Response:
    """Stream integrity-verified executive PDF report bytes for a tenant scan."""
    report, pdf_bytes = await service.get_scan_report_pdf_bytes(auth, scan_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="secscan-report-{scan_id}.pdf"',
            "X-Content-Type-Options": "nosniff",
            "ETag": f'"{report.sha256_hash}"',
        },
    )
