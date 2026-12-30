"""Tenant-scoped aggregation queries for Executive Security Posture Overview (INV-02)."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.domain import Domain
from app.models.finding import Finding
from app.models.scan_job import ScanJob


async def list_org_domains(
    session: AsyncSession,
    organization_id: UUID,
) -> list[Domain]:
    """Return all domains owned by organization_id."""
    stmt = select(Domain).where(Domain.organization_id == organization_id)
    return list((await session.execute(stmt)).scalars().all())


async def count_active_assets(
    session: AsyncSession,
    organization_id: UUID,
) -> int:
    """Count active discovered assets scoped to organization_id."""
    stmt = select(func.count(Asset.id)).where(
        Asset.organization_id == organization_id,
        Asset.is_active.is_(True),
    )
    return int((await session.execute(stmt)).scalar_one())


async def list_finding_status_and_severity_counts(
    session: AsyncSession,
    organization_id: UUID,
) -> list[tuple[UUID, str, str, int]]:
    """Return (domain_id, status, severity, count) aggregates for organization_id."""
    stmt = (
        select(
            Finding.domain_id,
            Finding.status,
            Finding.severity,
            func.count(Finding.id),
        )
        .where(Finding.organization_id == organization_id)
        .group_by(Finding.domain_id, Finding.status, Finding.severity)
    )
    rows = (await session.execute(stmt)).all()
    return [
        (domain_id, str(status), str(severity), int(cnt))
        for domain_id, status, severity, cnt in rows
    ]


async def list_resolved_finding_timestamps(
    session: AsyncSession,
    organization_id: UUID,
) -> list[tuple[str, datetime, datetime]]:
    """Return (severity, first_seen_at, resolved_at) for fixed findings in organization_id."""
    stmt = select(
        Finding.severity,
        Finding.first_seen_at,
        Finding.resolved_at,
    ).where(
        Finding.organization_id == organization_id,
        Finding.status == "fixed",
        Finding.resolved_at.is_not(None),
    )
    rows = (await session.execute(stmt)).all()
    result: list[tuple[str, datetime, datetime]] = []
    for severity, first_seen_at, resolved_at in rows:
        if resolved_at is not None:
            result.append((str(severity), first_seen_at, resolved_at))
    return result


async def list_expiring_tls_assets(
    session: AsyncSession,
    organization_id: UUID,
    *,
    window_start: datetime,
    window_end: datetime,
) -> list[tuple[UUID, str, datetime]]:
    """Return active assets whose tls_expires_at falls in [window_start, window_end]."""
    stmt = (
        select(Asset.id, Asset.value, Asset.tls_expires_at)
        .where(
            Asset.organization_id == organization_id,
            Asset.is_active.is_(True),
            Asset.tls_expires_at.is_not(None),
            Asset.tls_expires_at >= window_start,
            Asset.tls_expires_at <= window_end,
        )
        .order_by(Asset.tls_expires_at.asc())
        .limit(25)
    )
    rows = (await session.execute(stmt)).all()
    return [
        (asset_id, str(value), expires_at)
        for asset_id, value, expires_at in rows
        if expires_at is not None
    ]


async def list_expiring_risk_acceptances(
    session: AsyncSession,
    organization_id: UUID,
    *,
    window_start: datetime,
    window_end: datetime,
) -> list[tuple[UUID, str, datetime]]:
    """Return accepted_risk findings expiring within [window_start, window_end]."""
    stmt = (
        select(Finding.id, Finding.title, Finding.risk_accepted_until)
        .where(
            Finding.organization_id == organization_id,
            Finding.status == "accepted_risk",
            Finding.risk_accepted_until.is_not(None),
            Finding.risk_accepted_until >= window_start,
            Finding.risk_accepted_until <= window_end,
        )
        .order_by(Finding.risk_accepted_until.asc())
        .limit(25)
    )
    rows = (await session.execute(stmt)).all()
    return [
        (finding_id, str(title), expires_at)
        for finding_id, title, expires_at in rows
        if expires_at is not None
    ]


async def list_completed_scans_for_org(
    session: AsyncSession,
    organization_id: UUID,
    *,
    per_domain_limit: int = 6,
) -> list[ScanJob]:
    """Return up to per_domain_limit latest completed scans per domain (bounded O(domains))."""
    ranked = (
        select(
            ScanJob.id.label("scan_id"),
            func.row_number()
            .over(
                partition_by=ScanJob.domain_id,
                order_by=(
                    ScanJob.completed_at.desc().nullslast(),
                    ScanJob.created_at.desc(),
                    ScanJob.id.desc(),
                ),
            )
            .label("rn"),
        )
        .where(
            ScanJob.organization_id == organization_id,
            ScanJob.status == "completed",
        )
        .subquery()
    )
    stmt = (
        select(ScanJob)
        .join(ranked, ScanJob.id == ranked.c.scan_id)
        .where(ranked.c.rn <= per_domain_limit)
        .order_by(
            ScanJob.completed_at.desc().nullslast(),
            ScanJob.created_at.desc(),
            ScanJob.id.desc(),
        )
    )
    return list((await session.execute(stmt)).scalars().all())


async def list_recent_scans(
    session: AsyncSession,
    organization_id: UUID,
    *,
    limit: int = 5,
) -> list[ScanJob]:
    """Return the latest N scan jobs across organization_id ordered by created_at DESC."""
    stmt = (
        select(ScanJob)
        .where(ScanJob.organization_id == organization_id)
        .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
        .limit(limit)
    )
    return list((await session.execute(stmt)).scalars().all())
