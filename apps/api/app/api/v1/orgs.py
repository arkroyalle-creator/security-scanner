"""Thin HTTP v1 controller for Organization Settings and Purge (zero SQLAlchemy)."""

from typing import Annotated, Protocol
from uuid import UUID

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


class _OrgSettingsView(Protocol):
    id: UUID
    name: str
    plan_tier: str
    report_language: str
    max_domains: int
    max_scans_per_month: int
    brand_display_name: str | None
    brand_primary_color: str | None
    brand_logo_data_uri: str | None


def _to_settings_response(org: _OrgSettingsView) -> OrgSettingsResponse:
    """Serialize an organization settings record without importing ORM models."""
    return OrgSettingsResponse(
        organization_id=org.id,
        name=org.name,
        plan_tier=org.plan_tier,
        report_language=_to_report_language(org.report_language),
        max_domains=org.max_domains,
        max_scans_per_month=org.max_scans_per_month,
        brand_display_name=org.brand_display_name,
        brand_primary_color=org.brand_primary_color,
        brand_logo_data_uri=org.brand_logo_data_uri,
        white_label_enabled=(org.plan_tier == "agency"),
    )


@router.get(
    "/settings",
    response_model=OrgSettingsResponse,
    status_code=status.HTTP_200_OK,
)
async def get_organization_settings(
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_AND_ABOVE))],
    service: Annotated[OrgSettingsService, Depends(get_org_settings_service)],
) -> OrgSettingsResponse:
    """Fetch organization preferences, white-label branding, and plan quotas (viewer+ role)."""
    org = await service.get_settings(auth)
    return _to_settings_response(org)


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
    """Update organization report_language and/or Agency branding with audit logging (admin+)."""
    org = await service.update_settings(
        auth,
        payload=payload,
        ip_address=_extract_client_ip(request),
    )
    return _to_settings_response(org)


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
