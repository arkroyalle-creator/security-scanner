"""Pydantic v2 schemas for Organization Settings, Usage, and Purge API v1 (INV-11)."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

ReportLanguage = Literal["en", "ar", "ckb"]
PlanTier = Literal["free", "starter", "pro", "agency"]


class OrgSettingsResponse(BaseModel):
    """Organization-level preferences, white-label branding, and plan limits."""

    model_config = ConfigDict(frozen=True)

    organization_id: UUID
    name: str
    plan_tier: str
    report_language: ReportLanguage
    max_domains: int
    max_scans_per_month: int
    brand_display_name: str | None = None
    brand_primary_color: str | None = None
    brand_logo_data_uri: str | None = None
    white_label_enabled: bool = False


class OrgSettingsUpdateRequest(BaseModel):
    """Payload for PATCH /api/v1/orgs/{org_id}/settings."""

    model_config = ConfigDict(extra="forbid")

    report_language: ReportLanguage | None = None
    brand_display_name: str | None = None
    brand_primary_color: str | None = None
    brand_logo_data_uri: str | None = None


class PlanEntitlementsResponse(BaseModel):
    """Plan entitlement matrix entry serialized for org usage & dashboard views (§9.1)."""

    model_config = ConfigDict(frozen=True)

    plan_tier: PlanTier
    monthly_price_usd: int
    max_domains: int
    max_subdomains_per_domain: int
    max_scans_per_month: int
    max_seats: int
    active_nuclei_enabled: bool
    white_label_pdf: bool
    api_keys_enabled: bool
    notification_channels_allowed: list[str]


class OrgUsageResponse(BaseModel):
    """Tenant resource usage snapshot and plan entitlements (GET /orgs/{org_id}/usage)."""

    model_config = ConfigDict(frozen=True)

    organization_id: UUID
    plan_tier: PlanTier
    billing_provider: str
    domains_used: int
    max_domains: int
    scans_used_this_month: int
    max_scans_per_month: int
    max_subdomains_per_domain: int
    active_api_keys: int
    entitlements: PlanEntitlementsResponse


class OrgPurgeResponse(BaseModel):
    """Accepted response returned when an owner requests deterministic tenant erasure."""

    model_config = ConfigDict(frozen=True)

    purge_job_id: UUID
    organization_id: UUID
    state: str
    requested_at: datetime
