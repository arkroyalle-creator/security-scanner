"""Thin HTTP v1 controllers for encrypted Notification Channels (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.notification import (
    NotificationChannelCreateRequest,
    NotificationChannelListResponse,
    NotificationChannelResponse,
    WebhookDeliveryItem,
    WebhookDeliveryListResponse,
)
from app.services.notification_service import (
    MaskedChannelView,
    NotificationService,
    get_notification_service,
)

router = APIRouter(prefix="/orgs/{org_id}/notification-channels", tags=["notification-channels"])

_ADMIN_ROLES = ("owner", "admin")
_VIEWER_ROLES = ("owner", "admin", "member", "viewer")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _to_response(view: MaskedChannelView) -> NotificationChannelResponse:
    return NotificationChannelResponse(
        id=view.channel.id,
        organization_id=view.channel.organization_id,
        name=view.channel.name,
        channel_type=view.channel.channel_type,
        min_severity=view.channel.min_severity,
        is_enabled=view.channel.is_enabled,
        target_hint=view.target_hint,
        has_signing_secret=view.has_signing_secret,
        created_at=view.channel.created_at,
    )


@router.post(
    "",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_notification_channel(
    payload: NotificationChannelCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[NotificationService, Depends(get_notification_service)],
) -> NotificationChannelResponse:
    """Register an SSRF-validated, AES-256-GCM encrypted notification channel."""
    view = await service.create_channel(
        auth,
        name=payload.name,
        channel_type=payload.channel_type,
        config=payload.config,
        min_severity=payload.min_severity,
        is_enabled=payload.is_enabled,
        ip_address=_extract_client_ip(request),
    )
    return _to_response(view)


@router.get(
    "",
    response_model=NotificationChannelListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_notification_channels(
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[NotificationService, Depends(get_notification_service)],
) -> NotificationChannelListResponse:
    """List tenant notification channels with all secret values masked."""
    views = await service.list_channels(auth)
    return NotificationChannelListResponse(items=[_to_response(v) for v in views])


@router.get(
    "/{channel_id}/deliveries",
    response_model=WebhookDeliveryListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_channel_deliveries(
    channel_id: UUID,
    auth: Annotated[AuthContext, Depends(require_org_role(_VIEWER_ROLES))],
    service: Annotated[NotificationService, Depends(get_notification_service)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> WebhookDeliveryListResponse:
    """List recent sanitized delivery attempts for a tenant notification channel (viewer+)."""
    deliveries = await service.list_channel_deliveries(auth, channel_id, limit=limit)
    return WebhookDeliveryListResponse(
        channel_id=channel_id,
        items=[WebhookDeliveryItem.model_validate(d) for d in deliveries],
    )


@router.delete(
    "/{channel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_notification_channel(
    channel_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[NotificationService, Depends(get_notification_service)],
) -> Response:
    """Delete a tenant-scoped notification channel and record an audit log entry."""
    await service.delete_channel(
        auth,
        channel_id=channel_id,
        ip_address=_extract_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
