"""Thin HTTP v1 controllers for PDF and SARIF 2.1.0 Scan Reports (zero SQLAlchemy)."""

import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status

from app.core.auth import AuthContext, require_org_role_or_api_key
from app.schemas.report import ScanReportMetadataResponse
from app.services.report_service import ReportService, get_report_service
from app.services.sarif_service import SarifService, get_sarif_service

router = APIRouter(prefix="/orgs/{org_id}/scans", tags=["reports"])

_SARIF_SCOPES = ("findings:read", "reports:read")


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
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "reports:read")),
    ],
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
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "reports:read")),
    ],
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


@router.get(
    "/{scan_id}/report.sarif",
    status_code=status.HTTP_200_OK,
    responses={
        200: {
            "content": {"application/sarif+json": {}},
            "description": "OASIS SARIF 2.1.0 security report for GitHub Code Scanning.",
        }
    },
)
async def download_scan_report_sarif(
    scan_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _SARIF_SCOPES)),
    ],
    service: Annotated[SarifService, Depends(get_sarif_service)],
    include_suppressed: Annotated[bool, Query()] = False,
) -> Response:
    """Export a completed scan's findings as OASIS SARIF 2.1.0 JSON."""
    payload = await service.generate_scan_sarif(
        auth,
        scan_id,
        include_suppressed=include_suppressed,
    )
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return Response(
        content=body,
        media_type="application/sarif+json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="secscan-{scan_id}.sarif"',
            "X-Content-Type-Options": "nosniff",
        },
    )
