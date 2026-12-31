"""Thin HTTP v1 controllers for Findings browsing, detail, and triage (zero SQLAlchemy)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.auth import (
    AuthContext,
    require_human_org_role,
    require_org_role,
    require_org_role_or_api_key,
)
from app.schemas.finding import (
    BulkFindingTriageRequest,
    BulkFindingTriageResponse,
    DomainFindingsListResponse,
    FindingAssigneeUpdateRequest,
    FindingCommentCreateRequest,
    FindingCommentListResponse,
    FindingCommentResponse,
    FindingDetailResponse,
    FindingEventResponse,
    FindingTriageRequest,
    FindingTriageResponse,
    OrgFindingsListResponse,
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
_MEMBER_ROLES = ("owner", "admin", "member")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.get(
    "/findings",
    response_model=OrgFindingsListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_org_findings(
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[FindingService, Depends(get_finding_service)],
    domain_id: Annotated[UUID | None, Query()] = None,
    severity: Annotated[FindingSeverity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
    assigned_to: Annotated[str | None, Query()] = None,
    cursor: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> OrgFindingsListResponse:
    """List findings across an organization with optional domain, severity, status, and assignee."""
    items, next_cursor = await service.list_org_findings(
        auth,
        domain_id=domain_id,
        severity=severity,
        status=finding_status,
        assigned_to=assigned_to,
        cursor=cursor,
        limit=limit,
    )
    return OrgFindingsListResponse(
        organization_id=auth.organization_id,
        domain_id=domain_id,
        items=[FindingResponse.model_validate(item) for item in items],
        next_cursor=next_cursor,
        limit=limit,
    )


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
    assigned_to: Annotated[str | None, Query()] = None,
    cursor: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> DomainFindingsListResponse:
    """List findings for a tenant-scoped domain with cursor pagination and filters."""
    items, next_cursor = await service.list_domain_findings(
        auth,
        domain_id,
        severity=severity,
        status=finding_status,
        assigned_to=assigned_to,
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
        assigned_to_user_id=finding.assigned_to_user_id,
        events=[FindingEventResponse.model_validate(ev) for ev in events],
    )


@router.get(
    "/findings/{finding_id}/export/markdown",
    status_code=status.HTTP_200_OK,
)
async def export_finding_markdown(
    finding_id: UUID,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", ("findings:read", "reports:read"))),
    ],
    export_service: Annotated[
        FindingExportService,
        Depends(get_finding_export_service),
    ],
) -> Response:
    """Export a single finding as a HackerOne/Bugcrowd/Pentest Markdown report."""
    result = await export_service.export_finding_markdown(
        auth,
        finding_id,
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


@router.patch(
    "/findings/{finding_id}/assignee",
    response_model=FindingResponse,
    status_code=status.HTTP_200_OK,
)
async def assign_finding(
    finding_id: UUID,
    payload: FindingAssigneeUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_human_org_role(_MEMBER_ROLES))],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> FindingResponse:
    """Assign or unassign a finding to a validated member of this organization (member+ human)."""
    finding = await service.assign_finding(
        auth,
        finding_id,
        assigned_to_user_id=payload.assigned_to_user_id,
        ip_address=_extract_client_ip(request),
    )
    return FindingResponse.model_validate(finding)


@router.get(
    "/findings/{finding_id}/comments",
    response_model=FindingCommentListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_finding_comments(
    finding_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> FindingCommentListResponse:
    """List chronological remediation comments for a tenant-scoped finding."""
    items, total = await service.list_finding_comments(auth, finding_id)
    return FindingCommentListResponse(
        items=[FindingCommentResponse.model_validate(item) for item in items],
        total=total,
    )


@router.post(
    "/findings/{finding_id}/comments",
    response_model=FindingCommentResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_finding_comment(
    finding_id: UUID,
    payload: FindingCommentCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_human_org_role(_MEMBER_ROLES))],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> FindingCommentResponse:
    """Create a secret-scrubbed remediation comment on a finding (member+ human)."""
    comment = await service.create_finding_comment(
        auth,
        finding_id,
        body=payload.body,
        ip_address=_extract_client_ip(request),
    )
    return FindingCommentResponse.model_validate(comment)


@router.delete(
    "/findings/{finding_id}/comments/{comment_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_finding_comment(
    finding_id: UUID,
    comment_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_human_org_role(_MEMBER_ROLES))],
    service: Annotated[FindingService, Depends(get_finding_service)],
) -> Response:
    """Delete a remediation comment (permitted only for author or org admin/owner)."""
    await service.delete_finding_comment(
        auth,
        finding_id,
        comment_id,
        ip_address=_extract_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
