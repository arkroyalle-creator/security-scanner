"""Pydantic v2 DTOs for Domain Verification API v1."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ScanCadence = Literal["manual", "weekly", "daily"]


class DomainCreateRequest(BaseModel):
    """Request payload for registering a target domain."""

    hostname: str = Field(..., min_length=1, max_length=255)
    scan_cadence: ScanCadence = "weekly"


class VerificationInstructions(BaseModel):
    """DNS TXT record setup instructions for domain ownership proof."""

    method: Literal["dns_txt"] = "dns_txt"
    record_type: Literal["TXT"] = "TXT"
    host: str
    value: str


class DomainResponse(BaseModel):
    """Serialized domain state."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    hostname: str
    verification_token: str
    verification_method: str
    is_verified: bool
    verified_at: datetime | None
    verification_expires_at: datetime | None
    scan_cadence: str
    preferred_scan_hour_utc: int
    next_scan_at: datetime | None
    last_security_score: int | None
    created_at: datetime
    updated_at: datetime


class DomainCreateResponse(DomainResponse):
    """Response payload on domain registration including DNS TXT instructions."""

    verification_instructions: VerificationInstructions


class DomainListResponse(BaseModel):
    """Cursor-paginated list of organization domains."""

    items: list[DomainResponse]
    next_cursor: UUID | None = None
    limit: int


class DomainVerifyResponse(BaseModel):
    """Response payload on successful cryptographic domain verification."""

    domain: DomainResponse
    verified: bool
    method: Literal["dns_txt"]
    checked_at: datetime
    resolved_ips: list[str]
