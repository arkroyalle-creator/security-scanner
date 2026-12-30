"""Deduplicated security findings ORM model (findings)."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Numeric,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.models.base import Base


class Finding(Base):
    """Tenant-scoped deduplicated vulnerability finding with deterministic SHA-256 fingerprint."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="severity",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'fixed', 'false_positive', 'accepted_risk')",
            name="status",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="cvss_score",
        ),
        UniqueConstraint(
            "organization_id",
            "domain_id",
            "fingerprint",
            name="uq_findings_org_domain_fingerprint",
        ),
        Index(
            "idx_findings_org_severity_status",
            "organization_id",
            "severity",
            "status",
        ),
        Index(
            "idx_findings_domain_status",
            "domain_id",
            "status",
        ),
        Index(
            "idx_findings_domain_norm_target",
            "domain_id",
            "normalized_target",
        ),
        Index(
            "ix_findings_risk_accepted_until",
            "risk_accepted_until",
            postgresql_where=text("risk_accepted_until IS NOT NULL"),
        ),
        Index(
            "ix_findings_org_assignee",
            "organization_id",
            "assigned_to_user_id",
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
    domain_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("domains.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
    )
    first_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_target: Mapped[str | None] = mapped_column(Text, nullable=True)
    plugin_id: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="open",
        server_default=text("'open'"),
    )
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    remediation_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_triage: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    risk_accepted_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    suppression_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=True,
    )
