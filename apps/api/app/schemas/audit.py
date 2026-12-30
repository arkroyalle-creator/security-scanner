"""Pydantic v2 response schemas for the Immutable Compliance Audit Log API v1."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AuditLogItem(BaseModel):
    """Serialized append-only compliance audit log entry."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    actor_user_id: UUID | None
    action: str
    resource_type: str
    resource_id: UUID | None
    metadata: dict[str, Any]
    ip_address: str | None
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Cursor-paginated compliance audit log listing with filter facets."""

    model_config = ConfigDict(frozen=True)

    items: list[AuditLogItem]
    next_cursor: UUID | None
    distinct_actions: list[str]
