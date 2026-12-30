"""Pydantic v2 request and masked response schemas for Notification Channels API v1."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ChannelType = Literal["email", "slack", "discord", "telegram", "webhook"]
ChannelMinSeverity = Literal["critical", "high", "medium", "low", "info"]
DeliveryStatus = Literal["pending", "delivered", "failed"]


class NotificationChannelCreateRequest(BaseModel):
    """Request payload to register an encrypted tenant notification channel."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)
    channel_type: ChannelType
    config: dict[str, Any]
    min_severity: ChannelMinSeverity = "high"
    is_enabled: bool = True


class NotificationChannelResponse(BaseModel):
    """Masked notification channel view — never exposes raw secrets or credentials."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    organization_id: UUID
    name: str
    channel_type: str
    min_severity: str
    is_enabled: bool
    target_hint: str
    has_signing_secret: bool
    created_at: datetime


class NotificationChannelListResponse(BaseModel):
    """List response for tenant notification channels."""

    items: list[NotificationChannelResponse]


class WebhookDeliveryItem(BaseModel):
    """Single notification delivery attempt log entry (never exposes channel secrets)."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    id: UUID
    channel_id: UUID
    scan_job_id: UUID | None
    attempt_number: int
    http_status: int | None
    status: DeliveryStatus
    error_detail: str | None
    created_at: datetime


class WebhookDeliveryListResponse(BaseModel):
    """Paginated/capped delivery history list for a single notification channel."""

    model_config = ConfigDict(frozen=True)

    channel_id: UUID
    items: list[WebhookDeliveryItem]
