"""Pydantic v2 DTOs for Domain Security Score Trends & Diff Analytics API v1."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class SeverityBreakdown(BaseModel):
    """Counts of currently open findings grouped by severity."""

    model_config = ConfigDict(frozen=True)

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class TrendPoint(BaseModel):
    """Single completed scan point in chronological security score trend."""

    model_config = ConfigDict(frozen=True)

    scan_job_id: UUID
    completed_at: datetime
    trigger_type: str
    security_score: int
    score_delta: int
    new_findings: int = 0
    fixed_findings: int = 0
    persisting_findings: int = 0
    reopened_findings: int = 0


class DomainTrendsResponse(BaseModel):
    """Chronological security posture trend and open finding severity breakdown."""

    model_config = ConfigDict(frozen=True)

    domain_id: UUID
    hostname: str
    current_score: int | None
    latest_delta: int | None
    total_completed_scans: int
    open_severity_breakdown: SeverityBreakdown
    points: list[TrendPoint]
