"""Verified target domains ORM model."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.models.base import Base

if TYPE_CHECKING:
    from app.models.organization import Organization


class Domain(Base):
    """Tenant-scoped domain & cryptographic ownership verification state (Section 4)."""

    __tablename__ = "domains"
    __table_args__ = (
        CheckConstraint("hostname = LOWER(hostname)", name="hostname_lowercase"),
        CheckConstraint(
            "verification_method IN ('dns_txt', 'http_well_known')",
            name="verification_method",
        ),
        CheckConstraint(
            "scan_cadence IN ('manual', 'weekly', 'daily')",
            name="scan_cadence",
        ),
        CheckConstraint(
            "preferred_scan_hour_utc BETWEEN 0 AND 23",
            name="preferred_scan_hour_utc",
        ),
        CheckConstraint(
            "last_security_score BETWEEN 0 AND 100",
            name="last_security_score",
        ),
        UniqueConstraint(
            "organization_id",
            "hostname",
            name="uq_domains_org_hostname",
        ),
        Index(
            "idx_domains_due_scans",
            "next_scan_at",
            postgresql_where=text("is_verified = TRUE AND scan_cadence <> 'manual'"),
        ),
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
    hostname: Mapped[str] = mapped_column(Text, nullable=False)
    verification_token: Mapped[str] = mapped_column(Text, nullable=False)
    verification_method: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="dns_txt",
        server_default=text("'dns_txt'"),
    )
    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    verification_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    scan_cadence: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="weekly",
        server_default=text("'weekly'"),
    )
    preferred_scan_hour_utc: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=2,
        server_default=text("2"),
    )
    next_scan_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_security_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    organization: Mapped[Organization] = relationship(back_populates="domains")
