"""Pydantic v2 DTOs for the Passive 5-Second Public Security Checker (PLG Engine)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

CheckStatus = Literal["pass", "warn", "fail"]
SecurityGrade = Literal["A+", "A", "B", "C", "D", "F"]


class PublicInstantCheckRequest(BaseModel):
    """Request body for POST /api/v1/public/instant-check."""

    hostname: str = Field(..., min_length=1, max_length=255)


class TLSInspectionResult(BaseModel):
    """Passive TLS handshake and leaf certificate hygiene inspection summary."""

    tls_supported: bool
    protocol_version: str | None = None
    days_until_expiry: int | None = None
    is_expired: bool = False
    issuer_cn: str | None = None
    san_matches: bool = False
    error: str | None = None


class PassiveCheckItem(BaseModel):
    """Single deterministic passive security hygiene check outcome."""

    check_id: str
    title: str
    status: CheckStatus
    weight: int = Field(..., ge=0, le=100)
    earned: int = Field(..., ge=0, le=100)
    detail: str
    recommendation: str


class PublicInstantCheckResponse(BaseModel):
    """Response body for POST /api/v1/public/instant-check."""

    hostname: str
    score: int = Field(..., ge=0, le=100)
    grade: SecurityGrade
    cached: bool
    checked_at: datetime
    duration_ms: int = Field(..., ge=0)
    tls: TLSInspectionResult
    checks: list[PassiveCheckItem]
    cta_message: str
