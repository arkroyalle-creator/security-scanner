"""Public 5-second passive security checker funnel records (public_instant_scans)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, SmallInteger, Text, desc, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.models.base import Base


class PublicInstantScan(Base):
    """Audit & funnel analytics record for public passive security checks (hashed IP only)."""

    __tablename__ = "public_instant_scans"
    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="score"),
        CheckConstraint("grade IN ('A+', 'A', 'B', 'C', 'D', 'F')", name="grade"),
        CheckConstraint("duration_ms >= 0", name="duration_ms"),
        Index(
            "idx_public_instant_scans_host_created",
            "normalized_hostname",
            desc("created_at"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    normalized_hostname: Mapped[str] = mapped_column(Text, nullable=False)
    requester_ip_hash: Mapped[str] = mapped_column(Text, nullable=False)
    score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    grade: Mapped[str] = mapped_column(Text, nullable=False)
    checks_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
