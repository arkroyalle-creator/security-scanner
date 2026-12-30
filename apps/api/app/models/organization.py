"""Multi-tenant organization and RBAC membership ORM models."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.models.base import Base

if TYPE_CHECKING:
    from app.models.domain import Domain


class Organization(Base):
    """Multi-tenant root table (Section 4: organizations)."""

    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint(
            "plan_tier IN ('free', 'starter', 'pro', 'agency')",
            name="plan_tier",
        ),
        CheckConstraint(
            "report_language IN ('en', 'ar', 'ckb')",
            name="report_language",
        ),
        CheckConstraint(
            "billing_provider IN ('manual', 'payoneer', 'stripe', 'paddle', 'polar')",
            name="billing_provider",
        ),
        CheckConstraint(
            "purge_state IS NULL OR purge_state IN ('requested', 'running', 'completed')",
            name="purge_state",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    slug: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    plan_tier: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="free",
        server_default=text("'free'"),
    )
    max_domains: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    max_subdomains_per_domain: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=15,
        server_default=text("15"),
    )
    max_scans_per_month: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=4,
        server_default=text("4"),
    )
    report_language: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="en",
        server_default=text("'en'"),
    )
    white_label_logo_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    brand_display_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    brand_primary_color: Mapped[str | None] = mapped_column(String(7), nullable=True)
    brand_logo_data_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    billing_email: Mapped[str | None] = mapped_column(Text, nullable=True)
    billing_provider: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default="manual",
        server_default=text("'manual'"),
    )
    external_customer_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    purge_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    purge_state: Mapped[str | None] = mapped_column(Text, nullable=True)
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

    members: Mapped[list[OrganizationMember]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    domains: Mapped[list[Domain]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class OrganizationMember(Base):
    """Organization RBAC membership mapping Supabase auth.users.id (Section 4)."""

    __tablename__ = "organization_members"
    __table_args__ = (
        CheckConstraint(
            "role IN ('owner', 'admin', 'member', 'viewer')",
            name="role",
        ),
        UniqueConstraint(
            "organization_id",
            "user_id",
            name="uq_organization_members_org_user",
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
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="owner",
        server_default=text("'owner'"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    organization: Mapped[Organization] = relationship(back_populates="members")
