"""Thin HTTP v1 controller for Executive Security Posture Overview (zero SQLAlchemy)."""

from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.auth import AuthContext, require_org_role_or_api_key
from app.schemas.overview import OrgOverviewResponse
from app.services.overview_service import OverviewService, get_overview_service

router = APIRouter(prefix="/orgs/{org_id}/overview", tags=["overview"])

_OVERVIEW_READ_SCOPES = ("findings:read", "scans:read")


@router.get(
    "",
    response_model=OrgOverviewResponse,
    status_code=status.HTTP_200_OK,
)
async def get_org_overview(
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", _OVERVIEW_READ_SCOPES)),
    ],
    service: Annotated[OverviewService, Depends(get_overview_service)],
) -> OrgOverviewResponse:
    """Return org-wide security posture score, MTTR, 14-day expiry alerts, and recent activity."""
    return await service.get_org_overview(auth)
