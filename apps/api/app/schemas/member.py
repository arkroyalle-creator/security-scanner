"""Pydantic v2 DTO schemas for Organization Team Members & RBAC Management API."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

MemberRole = Literal["owner", "admin", "member", "viewer"]


class OrgMemberItem(BaseModel):
    """Serialized organization membership record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    user_id: UUID
    role: MemberRole
    created_at: datetime


class OrgMemberListResponse(BaseModel):
    """Tenant member roster alongside seat utilization and plan tier metadata."""

    items: list[OrgMemberItem]
    seats_used: int
    max_seats: int
    plan_tier: str


class OrgMemberCreateRequest(BaseModel):
    """Request payload for adding a user to an organization with an RBAC role."""

    user_id: UUID
    role: MemberRole = "member"


class OrgMemberUpdateRequest(BaseModel):
    """Request payload for updating an existing organization member's RBAC role."""

    role: MemberRole
