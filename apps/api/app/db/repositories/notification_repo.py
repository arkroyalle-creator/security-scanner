"""Tenant-scoped notification_channels and webhook_deliveries repository."""

from uuid import UUID

from sqlalchemy import delete, desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification_channel import NotificationChannel
from app.models.webhook_delivery import WebhookDelivery


async def create_channel(
    session: AsyncSession,
    organization_id: UUID,
    *,
    name: str,
    channel_type: str,
    encrypted_config: bytes,
    min_severity: str,
    is_enabled: bool = True,
) -> NotificationChannel:
    """Insert an envelope-encrypted notification channel for an organization."""
    channel = NotificationChannel(
        organization_id=organization_id,
        name=name,
        channel_type=channel_type,
        encrypted_config=encrypted_config,
        min_severity=min_severity,
        is_enabled=is_enabled,
    )
    session.add(channel)
    await session.flush()
    await session.refresh(channel)
    return channel


async def list_channels(
    session: AsyncSession,
    organization_id: UUID,
    *,
    limit: int = 100,
) -> list[NotificationChannel]:
    """List notification channels strictly scoped to organization_id."""
    result = await session.execute(
        select(NotificationChannel)
        .where(NotificationChannel.organization_id == organization_id)
        .order_by(desc(NotificationChannel.created_at), desc(NotificationChannel.id))
        .limit(limit)
    )
    return list(result.scalars().all())


async def get_channel(
    session: AsyncSession,
    organization_id: UUID,
    channel_id: UUID,
) -> NotificationChannel | None:
    """Fetch a single notification channel strictly scoped to organization_id."""
    result = await session.execute(
        select(NotificationChannel).where(
            NotificationChannel.organization_id == organization_id,
            NotificationChannel.id == channel_id,
        )
    )
    return result.scalar_one_or_none()


async def delete_channel(
    session: AsyncSession,
    organization_id: UUID,
    channel_id: UUID,
) -> bool:
    """Delete a notification channel scoped to organization_id; returns True if deleted."""
    result = await session.execute(
        delete(NotificationChannel)
        .where(
            NotificationChannel.organization_id == organization_id,
            NotificationChannel.id == channel_id,
        )
        .returning(NotificationChannel.id)
    )
    return result.scalar_one_or_none() is not None


async def list_channel_deliveries(
    session: AsyncSession,
    organization_id: UUID,
    channel_id: UUID,
    *,
    limit: int = 20,
) -> list[WebhookDelivery]:
    """List recent delivery attempts strictly scoped to (organization_id, channel_id)."""
    stmt = (
        select(WebhookDelivery)
        .where(
            WebhookDelivery.organization_id == organization_id,
            WebhookDelivery.channel_id == channel_id,
        )
        .order_by(desc(WebhookDelivery.created_at), desc(WebhookDelivery.id))
        .limit(limit)
    )
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def list_deliveries(
    session: AsyncSession,
    organization_id: UUID,
    *,
    channel_id: UUID | None = None,
    limit: int = 50,
) -> list[WebhookDelivery]:
    """List recent notification delivery attempts strictly scoped to organization_id."""
    stmt = select(WebhookDelivery).where(WebhookDelivery.organization_id == organization_id)
    if channel_id is not None:
        stmt = stmt.where(WebhookDelivery.channel_id == channel_id)
    stmt = stmt.order_by(desc(WebhookDelivery.created_at), desc(WebhookDelivery.id)).limit(limit)
    result = await session.execute(stmt)
    return list(result.scalars().all())
