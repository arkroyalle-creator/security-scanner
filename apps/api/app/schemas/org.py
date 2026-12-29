"""Pydantic v2 response schema for Organization Purge API v1 (INV-11)."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class OrgPurgeResponse(BaseModel):
    """Accepted response returned when an owner requests deterministic tenant erasure."""

    model_config = ConfigDict(frozen=True)

    purge_job_id: UUID
    organization_id: UUID
    state: str
    requested_at: datetime
