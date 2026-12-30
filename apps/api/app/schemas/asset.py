"""Pydantic v2 DTOs for Attack Surface Asset Inventory API v1."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AssetItem(BaseModel):
    """Single discovered external asset with HTTP, technology, and TLS metadata."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    domain_id: UUID
    asset_type: str
    value: str
    hostname: str
    ip_addresses: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    http_status: int | None = None
    page_title: str | None = None
    tech_stack: list[str] = Field(default_factory=list)
    tls_issuer: str | None = None
    tls_expires_at: datetime | None = None
    tls_days_remaining: int | None = None
    is_active: bool
    first_seen_at: datetime
    last_seen_at: datetime


class AssetInventorySummary(BaseModel):
    """Aggregated EASM KPI metrics for a domain's discovered assets."""

    model_config = ConfigDict(frozen=True)

    total_assets: int
    active_assets: int
    expiring_tls_soon: int
    unique_technologies: list[str] = Field(default_factory=list)


class AssetInventoryResponse(BaseModel):
    """Paginated domain attack surface inventory response."""

    model_config = ConfigDict(frozen=True)

    domain_id: UUID
    hostname: str
    summary: AssetInventorySummary
    items: list[AssetItem]
    next_cursor: UUID | None = None
