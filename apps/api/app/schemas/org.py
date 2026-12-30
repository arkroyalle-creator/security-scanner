"""Pydantic v2 schemas for Organization Settings and Purge API v1 (INV-11)."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

ReportLanguage = Literal["en", "ar", "ckb"]


class OrgSettingsResponse(BaseModel):
    """Organization-level preferences and plan limits."""

    model_config = ConfigDict(frozen=True)

    organization_id: UUID
    name: str
    plan_tier: str
    report_language: ReportLanguage
    max_domains: int
    max_scans_per_month: int


class OrgSettingsUpdateRequest(BaseModel):
    """Payload for PATCH /api/v1/orgs/{org_id}/settings."""

    model_config = ConfigDict(extra="forbid")

    report_language: ReportLanguage


class OrgPurgeResponse(BaseModel):
    """Accepted response returned when an owner requests deterministic tenant erasure."""

    model_config = ConfigDict(frozen=True)

    purge_job_id: UUID
    organization_id: UUID
    state: str
    requested_at: datetime
