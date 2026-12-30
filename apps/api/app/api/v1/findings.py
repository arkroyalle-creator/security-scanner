"""Thin HTTP v1 controllers for Findings browsing, detail, and triage (zero SQLAlchemy)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.auth import AuthContext, require_org_role, require_org_role_or_api_key
from app.schemas.finding import (
    BulkFindingTriageRequest,
    BulkFindingTriageResponse,
    DomainFindingsListResponse,
    FindingDetailResponse,
    FindingEventResponse,
    FindingTriageRequest,
    FindingTriageResponse,
)
from app.schemas.scan import FindingResponse, FindingSeverity, FindingStatus
from app.services.export_service import (
    ExportFormat,
    FindingExportService,
    get_finding_export_service,
)
from app.services.finding_service import FindingService, get_finding_service

router = APIRouter(prefix="/orgs/{org_id}", tags=["findings"])

_ADMIN_ROLES = ("owner", "admin")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.get(
    "/domains/{domain_id}/findings",
    response_model=DomainFindingsListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_domain_findings(
    domain_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[FindingService, Depends(get_finding_service)],
    severity: Annotated[FindingSeverity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
    cursor: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> DomainFindingsListResponse:
    """List findings for a tenant-scoped domain with cursor pagination and filters."""
    items, next_cursor = await service.list_domain_findings(
        auth,
        domain_id,
        severity=severity,
        status=finding_status,
        cursor=cursor,
        limit=limit,
    )
    return DomainFindingsListResponse(
        domain_id=domain_id,
        items=[FindingResponse.model_validate(item) for item in items],
        next_cursor=next_cursor,
        limit=limit,
    )


@router.get(
    "/domains/{domain_id}/findings/export",
    status_code=status.HTTP_200_OK,
)
async def export_domain_findings(
    domain_id: UUID,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    export_service: Annotated[
        FindingExportService,
        Depends(get_finding_export_service),
    ],
    export_format: Annotated[ExportFormat, Query(alias="format")] = "csv",
    severity: Annotated[FindingSeverity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
) -> Response:
    """Export filtered domain findings as CWE-1236 formula-safe CSV or structured JSON."""
    result = await export_service.export_domain_findings(
        auth,
        domain_id,
        export_format=export_format,
        severity=severity,
        status=finding_status,
        ip_address=_extract_client_ip(request),
    )
    return Response(
        content=result.content,
        media_type=result.media_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'attachment; filename="{result.filename}"',
        },
    )


@router.post(
    "/findings/bulk-triage",
    response_model=BulkFindingTriageResponse,
    status_code=status.HTTP_200_OK,
)
async def bulk_triage_findings(
    payload: BulkFindingTriageRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> BulkFindingTriageResponse:
    """Atomically triage multiple findings with all-or-nothing isolation and audit logging."""
    updated_ids, suppression_reason, risk_accepted_until = await service.bulk_triage_findings(
        auth,
        finding_ids=payload.finding_ids,
        new_status=payload.status,
        reason=payload.reason,
        note=payload.note,
        risk_accepted_until=payload.risk_accepted_until,
        ip_address=_extract_client_ip(request),
    )
    return BulkFindingTriageResponse(
        updated_count=len(updated_ids),
        status=payload.status,
        risk_accepted_until=risk_accepted_until,
        suppression_reason=suppression_reason,
        finding_ids=updated_ids,
    )


@router.get(
    "/findings/{finding_id}",
    response_model=FindingDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def get_finding_detail(
    finding_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> FindingDetailResponse:
    """Retrieve full finding detail including ai_triage JSONB and event timeline."""
    finding, events = await service.get_finding_detail(auth, finding_id)
    return FindingDetailResponse(
        id=finding.id,
        organization_id=finding.organization_id,
        domain_id=finding.domain_id,
        asset_id=finding.asset_id,
        first_scan_id=finding.first_scan_id,
        last_scan_id=finding.last_scan_id,
        fingerprint=finding.fingerprint,
        plugin_id=finding.plugin_id,
        title=finding.title,
        severity=finding.severity,
        status=finding.status,
        cvss_score=finding.cvss_score,
        cwe_id=finding.cwe_id,
        owasp_category=finding.owasp_category,
        evidence=finding.evidence,
        remediation_summary=finding.remediation_summary,
        ai_triage=finding.ai_triage,
        first_seen_at=finding.first_seen_at,
        last_seen_at=finding.last_seen_at,
        resolved_at=finding.resolved_at,
        risk_accepted_until=finding.risk_accepted_until,
        suppression_reason=finding.suppression_reason,
        events=[FindingEventResponse.model_validate(ev) for ev in events],
    )


@router.patch(
    "/findings/{finding_id}",
    response_model=FindingTriageResponse,
    status_code=status.HTTP_200_OK,
)
async def triage_finding(
    finding_id: UUID,
    payload: FindingTriageRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> FindingTriageResponse:
    """Update human triage status on a finding, appending finding_events and audit_logs."""
    finding, event = await service.triage_finding(
        auth,
        finding_id,
        new_status=payload.status,
        note=payload.note,
        reason=payload.reason,
        risk_accepted_until=payload.risk_accepted_until,
        ip_address=_extract_client_ip(request),
    )
    return FindingTriageResponse(
        finding=FindingResponse.model_validate(finding),
        event=FindingEventResponse.model_validate(event),
    )
