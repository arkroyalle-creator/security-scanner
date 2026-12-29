"""Thin HTTP v1 controller for Organization Purge (INV-11, owner-only, zero SQLAlchemy)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.org import OrgPurgeResponse
from app.services.org_purge_service import OrgPurgeService, get_org_purge_service

router = APIRouter(prefix="/orgs/{org_id}", tags=["organizations"])

_OWNER_ONLY = ("owner",)


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.delete(
    "",
    response_model=OrgPurgeResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def delete_organization(
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_OWNER_ONLY))],
    service: Annotated[OrgPurgeService, Depends(get_org_purge_service)],
) -> OrgPurgeResponse:
    """Request deterministic multi-store tenant erasure (INV-11, strictly owner-only)."""
    purge_job, requested_at = await service.request_org_purge(
        auth,
        ip_address=_extract_client_ip(request),
    )
    return OrgPurgeResponse(
        purge_job_id=purge_job.id,
        organization_id=auth.organization_id,
        state=purge_job.state,
        requested_at=requested_at,
    )
