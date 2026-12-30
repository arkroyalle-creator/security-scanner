"""Pydantic v2 DTOs for Findings browsing, timeline events, single & bulk triage workflow."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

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


class OrgFindingsListResponse(BaseModel):
    """Cursor-paginated list of findings across an organization (optionally filtered by domain)."""

    organization_id: UUID
    domain_id: UUID | None = None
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
    reason: str | None = Field(default=None, max_length=500)
    risk_accepted_until: datetime | None = None


class FindingTriageResponse(BaseModel):
    """Response body returning the updated finding and appended lifecycle event."""

    finding: FindingResponse
    event: FindingEventResponse


class BulkFindingTriageRequest(BaseModel):
    """Request body for POST /api/v1/orgs/{org_id}/findings/bulk-triage."""

    finding_ids: list[UUID] = Field(..., min_length=1, max_length=100)
    status: TriageableFindingStatus
    reason: str | None = Field(default=None, max_length=500)
    note: str | None = Field(default=None, max_length=1000)
    risk_accepted_until: datetime | None = None

    @field_validator("finding_ids")
    @classmethod
    def _deduplicate_preserving_order(cls, values: list[UUID]) -> list[UUID]:
        seen: set[UUID] = set()
        unique: list[UUID] = []
        for item in values:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique


class BulkFindingTriageResponse(BaseModel):
    """Response body summarizing an atomic multi-finding triage operation."""

    updated_count: int
    status: str
    risk_accepted_until: datetime | None
    suppression_reason: str | None
    finding_ids: list[UUID]


class FindingAssigneeUpdateRequest(BaseModel):
    """Request body for PATCH /api/v1/orgs/{org_id}/findings/{finding_id}/assignee."""

    model_config = ConfigDict(extra="forbid")

    assigned_to_user_id: UUID | None


class FindingCommentCreateRequest(BaseModel):
    """Request body for POST /api/v1/orgs/{org_id}/findings/{finding_id}/comments."""

    model_config = ConfigDict(extra="forbid")

    body: str = Field(..., min_length=1, max_length=2000)

    @field_validator("body")
    @classmethod
    def _strip_and_reject_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Comment body cannot be blank.")
        return stripped


class FindingCommentResponse(BaseModel):
    """Serialized remediation discussion comment on a finding."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    finding_id: UUID
    author_user_id: UUID
    body: str
    created_at: datetime


class FindingCommentListResponse(BaseModel):
    """Chronological list of remediation comments for a finding."""

    items: list[FindingCommentResponse]
    total: int
