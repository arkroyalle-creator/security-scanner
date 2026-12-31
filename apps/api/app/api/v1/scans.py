"""Thin HTTP v1 controllers for Scan Orchestration (zero SQLAlchemy imports)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Request, Response, status

from app.core.auth import AuthContext, require_org_role, require_org_role_or_api_key
from app.schemas.scan import (
    DomainScanTriggerRequest,
    FindingResponse,
    FindingSeverity,
    FindingStatus,
    ScanDiffResponse,
    ScanFindingsResponse,
    ScanJobResponse,
    ScanListResponse,
    ScanTriggerRequest,
    SignedReportLinkRequest,
    SignedReportLinkResponse,
    TriggerType,
)
from app.services.export_service import (
    FindingExportService,
    ScanExportFormat,
    get_finding_export_service,
)
from app.services.report_service import ReportService, get_report_service
from app.services.scan_service import ScanService, get_scan_service

router = APIRouter(prefix="/orgs/{org_id}", tags=["scans"])

_MEMBER_ROLES = ("owner", "admin", "member")
_SCAN_READ_SCOPES = ("scans:read", "findings:read")
_REPORT_LINK_SCOPES = ("scans:read", "reports:read")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _resolve_trigger_type(
    auth: AuthContext,
    request: Request,
    explicit: TriggerType | None,
) -> str:
    if auth.auth_method == "api_key":
        header_trigger = (request.headers.get("X-SecScan-Trigger") or "").strip().lower()
        if header_trigger == "github_action":
            return "github_action"
        if explicit in ("api", "github_action", "ci_webhook"):
            return explicit
        return "api"
    return explicit if explicit is not None else "manual"


def _extract_idempotency_key(request: Request) -> str | None:
    raw = request.headers.get("Idempotency-Key")
    if raw is None:
        return None
    cleaned = raw.strip()
    return cleaned[:128] if cleaned else None


@router.post(
    "/scans",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_scan(
    payload: ScanTriggerRequest,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("member", "scans:trigger")),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Trigger an authenticated asynchronous security scan for a verified domain."""
    job = await service.trigger_scan(
        auth,
        domain_id=payload.domain_id,
        trigger_type=_resolve_trigger_type(auth, request, payload.trigger_type),
        ip_address=_extract_client_ip(request),
        idempotency_key=_extract_idempotency_key(request),
    )
    return ScanJobResponse.model_validate(job)


@router.post(
    "/domains/{domain_id}/scans",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_domain_scan(
    domain_id: UUID,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("member", "scans:trigger")),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
    payload: Annotated[DomainScanTriggerRequest | None, Body()] = None,
) -> ScanJobResponse:
    """Trigger a scan for a specific verified domain (supports human JWT & X-API-Key)."""
    explicit = payload.trigger_type if payload is not None else None
    job = await service.trigger_scan(
        auth,
        domain_id=domain_id,
        trigger_type=_resolve_trigger_type(auth, request, explicit),
        ip_address=_extract_client_ip(request),
        idempotency_key=_extract_idempotency_key(request),
    )
    return ScanJobResponse.model_validate(job)


@router.get(
    "/scans",
    response_model=ScanListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_scans(
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _SCAN_READ_SCOPES)),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
    domain_id: Annotated[UUID | None, Query()] = None,
    cursor: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> ScanListResponse:
    """List scan jobs for an organization with optional domain filter and cursor pagination."""
    jobs, next_cursor = await service.list_scans(
        auth,
        domain_id=domain_id,
        cursor=cursor,
        limit=limit,
    )
    return ScanListResponse(
        items=[ScanJobResponse.model_validate(job) for job in jobs],
        next_cursor=next_cursor,
        limit=limit,
    )


@router.get(
    "/domains/{domain_id}/scans",
    response_model=ScanListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_domain_scans(
    domain_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _SCAN_READ_SCOPES)),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
    cursor: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> ScanListResponse:
    """List scan jobs for a specific domain with cursor pagination."""
    jobs, next_cursor = await service.list_scans(
        auth,
        domain_id=domain_id,
        cursor=cursor,
        limit=limit,
    )
    return ScanListResponse(
        items=[ScanJobResponse.model_validate(job) for job in jobs],
        next_cursor=next_cursor,
        limit=limit,
    )


@router.get(
    "/scans/{scan_id}",
    response_model=ScanJobResponse,
    status_code=status.HTTP_200_OK,
)
async def get_scan(
    scan_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _SCAN_READ_SCOPES)),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Retrieve a single tenant-scoped scan job."""
    job = await service.get_scan(auth, scan_id=scan_id)
    return ScanJobResponse.model_validate(job)


@router.get(
    "/scans/{scan_id}/diff",
    response_model=ScanDiffResponse,
    status_code=status.HTTP_200_OK,
)
async def get_scan_diff(
    scan_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "scans:read")),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanDiffResponse:
    """Return scan-to-scan finding diff and score delta for a completed scan."""
    return await service.get_scan_diff(auth, scan_id=scan_id)


@router.post(
    "/scans/{scan_id}/report-link",
    response_model=SignedReportLinkResponse,
    status_code=status.HTTP_200_OK,
)
async def create_signed_report_link(
    scan_id: UUID,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _REPORT_LINK_SCOPES)),
    ],
    report_service: Annotated[ReportService, Depends(get_report_service)],
    payload: Annotated[SignedReportLinkRequest | None, Body()] = None,
) -> SignedReportLinkResponse:
    """Mint a 15-minute (1-60m) HMAC-SHA256 signed download link for a completed PDF report."""
    ttl = payload.ttl_seconds if payload is not None else 900
    return await report_service.mint_signed_report_link(
        auth,
        scan_job_id=scan_id,
        ttl_seconds=ttl,
        ip_address=_extract_client_ip(request),
    )


@router.post(
    "/scans/{scan_id}/cancel",
    response_model=ScanJobResponse,
    status_code=status.HTTP_200_OK,
)
async def cancel_scan(
    scan_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_MEMBER_ROLES))],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Cancel an active queued or running scan job (human member+ only)."""
    job = await service.cancel_scan(
        auth,
        scan_id=scan_id,
        ip_address=_extract_client_ip(request),
    )
    return ScanJobResponse.model_validate(job)


@router.get(
    "/scans/{scan_id}/findings",
    response_model=ScanFindingsResponse,
    status_code=status.HTTP_200_OK,
)
async def list_scan_findings(
    scan_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
    severity: Annotated[FindingSeverity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ScanFindingsResponse:
    """List findings for a scan ordered by severity priority then first_seen_at DESC."""
    findings = await service.list_scan_findings(
        auth,
        scan_id=scan_id,
        severity=severity,
        status=finding_status,
        limit=limit,
    )
    return ScanFindingsResponse(
        scan_id=scan_id,
        items=[FindingResponse.model_validate(item) for item in findings],
        limit=limit,
    )


@router.get(
    "/scans/{scan_id}/export",
    status_code=status.HTTP_200_OK,
)
async def export_scan_report(
    scan_id: UUID,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", ("findings:read", "reports:read"))),
    ],
    export_service: Annotated[
        FindingExportService,
        Depends(get_finding_export_service),
    ],
    export_format: Annotated[ScanExportFormat, Query(alias="format")] = "markdown",
) -> Response:
    """Export a tenant-scoped scan report in Markdown, SARIF 2.1.0, CSV, or JSON format."""
    result = await export_service.export_scan_report(
        auth,
        scan_id,
        export_format=export_format,
        ip_address=_extract_client_ip(request),
    )
    return Response(
        content=result.content,
        media_type=result.media_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{result.filename}"',
        },
    )
