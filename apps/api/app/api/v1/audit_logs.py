"""Thin HTTP v1 controller for Immutable Compliance Audit Logs (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.audit import AuditLogListResponse
from app.services.audit_service import AuditService, get_audit_service

router = APIRouter(prefix="/orgs/{org_id}/audit-logs", tags=["audit-logs"])

_ADMIN_ROLES = ("owner", "admin")


@router.get(
    "",
    response_model=AuditLogListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_audit_logs(
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[AuditService, Depends(get_audit_service)],
    action: Annotated[str | None, Query(max_length=120)] = None,
    resource_type: Annotated[str | None, Query(max_length=120)] = None,
    cursor: Annotated[UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> AuditLogListResponse:
    """List append-only compliance audit logs for the tenant organization (human admin+ only)."""
    return await service.list_audit_logs(
        auth,
        action=action,
        resource_type=resource_type,
        cursor=cursor,
        limit=limit,
    )
