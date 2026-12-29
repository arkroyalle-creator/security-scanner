"""Pydantic v2 DTOs for Findings browsing, timeline events, and human triage workflow."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.scan import FindingResponse

TriageableFindingStatus = Literal["open", "acknowledged", "false_positive", "accepted_risk"]


class FindingEventResponse(BaseModel):
    """Serialized lifecycle event on a finding."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    finding_id: UUID
    scan_job_id: UUID | None
    event_type: str
    actor_user_id: UUID | None
    previous_status: str | None
    new_status: str | None
    note: str | None
    created_at: datetime


class DomainFindingsListResponse(BaseModel):
    """Cursor-paginated list of findings belonging to a domain."""

    domain_id: UUID
    items: list[FindingResponse]
    next_cursor: datetime | None = None
    limit: int


class FindingDetailResponse(FindingResponse):
    """Full finding detail including ai_triage payload and chronological event timeline."""

    events: list[FindingEventResponse]


class FindingTriageRequest(BaseModel):
    """Request body for PATCH /api/v1/orgs/{org_id}/findings/{finding_id}."""

    status: TriageableFindingStatus
    note: str | None = Field(default=None, max_length=1000)


class FindingTriageResponse(BaseModel):
    """Response body returning the updated finding and appended lifecycle event."""

    finding: FindingResponse
    event: FindingEventResponse
