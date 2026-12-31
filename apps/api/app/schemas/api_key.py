"""Pydantic v2 request and response schemas for Scoped API Keys v1."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ApiKeyScope = Literal[
    "scans:trigger",
    "scans:write",
    "scans:read",
    "findings:read",
    "findings:write",
    "domains:read",
    "reports:read",
]


def _default_api_key_scopes() -> list[ApiKeyScope]:
    return ["scans:trigger", "findings:read"]


class ApiKeyCreateRequest(BaseModel):
    """Request payload for creating a tenant-scoped API key."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)
    scopes: list[ApiKeyScope] = Field(
        default_factory=_default_api_key_scopes,
        min_length=1,
        max_length=10,
    )


class ApiKeyMetadataResponse(BaseModel):
    """Safe API key metadata — never exposes key_hash or plaintext key."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    id: UUID
    organization_id: UUID
    name: str
    key_prefix: str
    scopes: list[str]
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class ApiKeyCreateResponse(ApiKeyMetadataResponse):
    """Creation response returning plaintext_key exactly once."""

    plaintext_key: str


class ApiKeyListResponse(BaseModel):
    """List response for tenant API keys."""

    items: list[ApiKeyMetadataResponse]
