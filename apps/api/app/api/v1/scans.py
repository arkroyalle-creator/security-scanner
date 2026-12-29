"""Thin HTTP v1 controllers for Scan Orchestration (zero SQLAlchemy imports)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.scan import (
    FindingResponse,
    FindingSeverity,
    FindingStatus,
    ScanFindingsResponse,
    ScanJobResponse,
    ScanListResponse,
    ScanTriggerRequest,
)
from app.services.scan_service import ScanService, get_scan_service

router = APIRouter(prefix="/orgs/{org_id}/scans", tags=["scans"])

_MEMBER_ROLES = ("owner", "admin", "member")
_VIEWER_ROLES = ("owner", "admin", "member", "viewer")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.post(
    "",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_scan(
    payload: ScanTriggerRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_MEMBER_ROLES))],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Trigger an authenticated asynchronous security scan for a verified domain."""
    job = await service.trigger_scan(
        auth,
        domain_id=payload.domain_id,
        trigger_type=payload.trigger_type,
        ip_address=_extract_client_ip(request),
    )
    return ScanJobResponse.model_validate(job)


@router.get(
    "",
    response_model=ScanListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_scans(
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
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
    "/{scan_id}",
    response_model=ScanJobResponse,
    status_code=status.HTTP_200_OK,
)
async def get_scan(
    scan_id: UUID,
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Retrieve a single tenant-scoped scan job."""
    job = await service.get_scan(auth, scan_id=scan_id)
    return ScanJobResponse.model_validate(job)


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanJobResponse,
    status_code=status.HTTP_200_OK,
)
async def cancel_scan(
    scan_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_MEMBER_ROLES))],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanJobResponse:
    """Cancel an active queued or running scan job."""
    job = await service.cancel_scan(
        auth,
        scan_id=scan_id,
        ip_address=_extract_client_ip(request),
    )
    return ScanJobResponse.model_validate(job)


@router.get(
    "/{scan_id}/findings",
    response_model=ScanFindingsResponse,
    status_code=status.HTTP_200_OK,
)
async def list_scan_findings(
    scan_id: UUID,
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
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
