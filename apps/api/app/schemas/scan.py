"""Pydantic v2 DTOs for Scan Orchestration API v1."""

from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

TriggerType = Literal["manual", "scheduled", "ci_webhook", "api", "github_action"]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "acknowledged", "fixed", "false_positive", "accepted_risk"]


class ScanTriggerRequest(BaseModel):
    """Request body for POST /api/v1/orgs/{org_id}/scans."""

    domain_id: UUID
    trigger_type: TriggerType | None = None


class DomainScanTriggerRequest(BaseModel):
    """Optional request body for POST /api/v1/orgs/{org_id}/domains/{domain_id}/scans."""

    model_config = ConfigDict(extra="forbid")

    trigger_type: TriggerType | None = None


class ScanJobResponse(BaseModel):
    """Serialized scan job state."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    domain_id: UUID
    trigger_type: str
    source: str = "scanner"
    engagement_ref: str | None = None
    status: str
    score: int | None
    findings_summary: dict[str, Any]
    error_code: str | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanListResponse(BaseModel):
    """Cursor-paginated list of organization scan jobs."""

    items: list[ScanJobResponse]
    next_cursor: datetime | None = None
    limit: int


class FindingResponse(BaseModel):
    """Serialized vulnerability finding."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    domain_id: UUID
    asset_id: UUID | None
    first_scan_id: UUID | None
    last_scan_id: UUID | None
    fingerprint: str
    plugin_id: str
    title: str
    severity: str
    status: str
    cvss_score: Decimal | None
    cwe_id: str | None
    owasp_category: str | None
    evidence: dict[str, Any]
    remediation_summary: str | None
    ai_triage: dict[str, Any] | None
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    risk_accepted_until: datetime | None = None
    suppression_reason: str | None = None
    assigned_to_user_id: UUID | None = None


class ScanFindingsResponse(BaseModel):
    """Filtered findings associated with a scan job."""

    scan_id: UUID
    items: list[FindingResponse]
    limit: int


class ScanDiffFindingItem(BaseModel):
    """Compact finding entry rendered in scan-to-scan diff comparisons."""

    finding_id: UUID
    title: str
    severity: str
    status: str
    plugin_name: str
    target_url: str
    cwe_id: str | None = None
    cvss_score: float | None = None


class ScanDiffSummary(BaseModel):
    """Aggregate lifecycle change counts between consecutive completed scans."""

    new_count: int
    reopened_count: int
    resolved_count: int
    persistent_count: int


class ScanDiffResponse(BaseModel):
    """Scan-to-scan posture delta and categorized finding changes."""

    scan_id: UUID
    domain_id: UUID
    domain_name: str
    completed_at: datetime | None
    previous_scan_id: UUID | None
    previous_completed_at: datetime | None
    current_score: int | None
    previous_score: int | None
    score_delta: int | None
    is_baseline: bool
    summary: ScanDiffSummary
    new_findings: list[ScanDiffFindingItem]
    reopened_findings: list[ScanDiffFindingItem]
    resolved_findings: list[ScanDiffFindingItem]
    persistent_findings: list[ScanDiffFindingItem]


class SignedReportLinkRequest(BaseModel):
    """Optional request body for POST /api/v1/orgs/{org_id}/scans/{scan_id}/report-link."""

    model_config = ConfigDict(extra="forbid")

    ttl_seconds: int = Field(default=900, ge=60, le=3600)


class SignedReportLinkResponse(BaseModel):
    """Stateless HMAC-SHA256 time-bounded executive PDF share link (§9)."""

    model_config = ConfigDict(frozen=True)

    download_url: str
    expires_at: datetime
    ttl_seconds: int
