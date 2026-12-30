"""Thin HTTP v1 controller for Organization Settings and Purge (zero SQLAlchemy)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.org import (
    OrgPurgeResponse,
    OrgSettingsResponse,
    OrgSettingsUpdateRequest,
    OrgUsageResponse,
    ReportLanguage,
)
from app.services.billing import OrgUsageService, get_org_usage_service
from app.services.org_purge_service import OrgPurgeService, get_org_purge_service
from app.services.org_settings_service import OrgSettingsService, get_org_settings_service

router = APIRouter(prefix="/orgs/{org_id}", tags=["organizations"])

_OWNER_ONLY = ("owner",)
_ADMIN_AND_ABOVE = ("owner", "admin")
_VIEWER_AND_ABOVE = ("owner", "admin", "member", "viewer")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _to_report_language(raw: str) -> ReportLanguage:
    if raw == "ar":
        return "ar"
    if raw == "ckb":
        return "ckb"
    return "en"


@router.get(
    "/settings",
    response_model=OrgSettingsResponse,
    status_code=status.HTTP_200_OK,
)
async def get_organization_settings(
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_AND_ABOVE))],
    service: Annotated[OrgSettingsService, Depends(get_org_settings_service)],
) -> OrgSettingsResponse:
    """Fetch organization preferences and plan quotas (viewer+ role)."""
    org = await service.get_settings(auth)
    return OrgSettingsResponse(
        organization_id=org.id,
        name=org.name,
        plan_tier=org.plan_tier,
        report_language=_to_report_language(org.report_language),
        max_domains=org.max_domains,
        max_scans_per_month=org.max_scans_per_month,
    )


@router.patch(
    "/settings",
    response_model=OrgSettingsResponse,
    status_code=status.HTTP_200_OK,
)
async def update_organization_settings(
    payload: OrgSettingsUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_AND_ABOVE))],
    service: Annotated[OrgSettingsService, Depends(get_org_settings_service)],
) -> OrgSettingsResponse:
    """Update organization report_language with append-only audit logging (admin+ role)."""
    org = await service.update_report_language(
        auth,
        report_language=payload.report_language,
        ip_address=_extract_client_ip(request),
    )
    return OrgSettingsResponse(
        organization_id=org.id,
        name=org.name,
        plan_tier=org.plan_tier,
        report_language=_to_report_language(org.report_language),
        max_domains=org.max_domains,
        max_scans_per_month=org.max_scans_per_month,
    )


@router.get(
    "/usage",
    response_model=OrgUsageResponse,
    status_code=status.HTTP_200_OK,
)
async def get_organization_usage(
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_AND_ABOVE))],
    service: Annotated[OrgUsageService, Depends(get_org_usage_service)],
) -> OrgUsageResponse:
    """Return live tenant resource usage and plan entitlements (viewer+ role)."""
    return await service.get_usage(auth)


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
