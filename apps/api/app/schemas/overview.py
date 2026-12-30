"""Pydantic v2 DTOs for Executive Security Posture Overview API v1."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

ExpiringCategory = Literal["tls_certificate", "domain_verification", "risk_acceptance"]
ExpiringUrgency = Literal["critical", "warning"]


class PostureSummary(BaseModel):
    """Org-wide security score, domain/asset totals, and open finding severity counts."""

    average_security_score: float | None
    grade: str | None
    total_domains: int
    verified_domains: int
    active_assets: int
    open_critical: int
    open_high: int
    open_medium: int
    open_low: int
    open_info: int
    total_open_findings: int
    accepted_risk_count: int
    false_positive_count: int


class MttrMetrics(BaseModel):
    """Mean Time to Remediate computed from persisted finding resolution timestamps."""

    resolved_count: int
    mttr_hours: float | None
    mttr_by_severity: dict[str, float | None]


class ExpiringAlertItem(BaseModel):
    """Unified expiring-soon action item across TLS certs, verifications, and risk exceptions."""

    category: ExpiringCategory
    resource_id: UUID
    label: str
    expires_at: datetime
    days_remaining: int
    urgency: ExpiringUrgency


class DomainPostureItem(BaseModel):
    """Domain-level posture row ordered worst-score-first."""

    domain_id: UUID
    hostname: str
    is_verified: bool
    last_security_score: int | None
    open_critical: int
    open_high: int
    open_total: int
    last_scan_at: datetime | None
    next_scan_at: datetime | None


class RecentScanItem(BaseModel):
    """Compact recent scan activity entry across the organization."""

    scan_id: UUID
    domain_id: UUID
    hostname: str
    status: str
    trigger_type: str
    security_score: int | None
    score_delta: int | None
    created_at: datetime
    completed_at: datetime | None


class OrgOverviewResponse(BaseModel):
    """Executive CISO-ready security posture aggregation for an organization."""

    organization_id: UUID
    generated_at: datetime
    posture: PostureSummary
    mttr: MttrMetrics
    expiring_soon: list[ExpiringAlertItem]
    domains: list[DomainPostureItem]
    recent_scans: list[RecentScanItem]
