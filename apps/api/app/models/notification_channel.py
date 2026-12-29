"""Encrypted notification channel configuration ORM model (notification_channels)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.models.base import Base


class NotificationChannel(Base):
    """Tenant-scoped alert destination with AES-256-GCM envelope-encrypted config."""

    __tablename__ = "notification_channels"
    __table_args__ = (
        CheckConstraint(
            "channel_type IN ('email', 'slack', 'discord', 'telegram', 'webhook')",
            name="channel_type",
        ),
        CheckConstraint(
            "min_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="min_severity",
        ),
        Index("idx_notification_channels_org", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    channel_type: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_config: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    min_severity: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="high",
        server_default=text("'high'"),
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
