"""Pydantic v2 DTOs for Domain Verification & Schedule Management API v1."""

import math
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

ScanCadence = Literal["manual", "weekly", "daily"]
VerificationMethod = Literal["dns_txt", "http_well_known"]


class DomainCreateRequest(BaseModel):
    """Request payload for registering a target domain."""

    hostname: str = Field(..., min_length=1, max_length=255)
    scan_cadence: ScanCadence = "weekly"
    verification_method: VerificationMethod = "dns_txt"


class DomainUpdateRequest(BaseModel):
    """Request payload for updating a domain's scan cadence, UTC hour, or verification method."""

    scan_cadence: ScanCadence | None = None
    preferred_scan_hour_utc: int | None = Field(default=None, ge=0, le=23)
    verification_method: VerificationMethod | None = None

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "DomainUpdateRequest":
        """Reject empty PATCH payloads with RFC 7807 422 Validation Error."""
        if (
            self.scan_cadence is None
            and self.preferred_scan_hour_utc is None
            and self.verification_method is None
        ):
            raise ValueError(
                "At least one of scan_cadence, preferred_scan_hour_utc, or "
                "verification_method must be provided.",
            )
        return self


class DnsTxtVerificationInstructions(BaseModel):
    """DNS TXT record setup instructions for domain ownership proof."""

    method: Literal["dns_txt"] = "dns_txt"
    record_type: Literal["TXT"] = "TXT"
    host: str
    value: str


class HttpWellKnownVerificationInstructions(BaseModel):
    """HTTP /.well-known/secscan-verify.txt setup instructions for domain ownership proof."""

    method: Literal["http_well_known"] = "http_well_known"
    url: str
    value: str


VerificationInstructions = (
    DnsTxtVerificationInstructions | HttpWellKnownVerificationInstructions
)


class DomainResponse(BaseModel):
    """Serialized domain state including remaining verification validity days."""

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

    @computed_field  # type: ignore[prop-decorator]
    @property
    def verification_days_remaining(self) -> int | None:
        """Whole UTC days remaining until verification_expires_at (negative if expired)."""
        if self.verification_expires_at is None:
            return None
        expires_utc = (
            self.verification_expires_at.astimezone(UTC)
            if self.verification_expires_at.tzinfo is not None
            else self.verification_expires_at.replace(tzinfo=UTC)
        )
        delta_seconds = (expires_utc - datetime.now(UTC)).total_seconds()
        return math.floor(delta_seconds / 86400.0)


class DomainCreateResponse(DomainResponse):
    """Response payload on domain registration including ownership setup instructions."""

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
    method: VerificationMethod
    checked_at: datetime
    resolved_ips: list[str]
