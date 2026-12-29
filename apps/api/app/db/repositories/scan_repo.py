"""Tenant-scoped scan jobs, findings, and assets repository (INV-02)."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.services.exceptions import ScanStateConflictError

_ACTIVE_SCAN_STATUSES = ("queued", "running")
_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


async def count_active_scans(session: AsyncSession, organization_id: UUID) -> int:
    """Count queued or running scan jobs belonging to organization_id."""
    stmt = select(func.count(ScanJob.id)).where(
        ScanJob.organization_id == organization_id,
        ScanJob.status.in_(_ACTIVE_SCAN_STATUSES),
    )
    return int((await session.execute(stmt)).scalar_one())


async def count_scans_in_window(
    session: AsyncSession,
    organization_id: UUID,
    since: datetime,
) -> int:
    """Count scan jobs created since the given timestamp for monthly quota enforcement."""
    stmt = select(func.count(ScanJob.id)).where(
        ScanJob.organization_id == organization_id,
        ScanJob.created_at >= since,
    )
    return int((await session.execute(stmt)).scalar_one())


async def create_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    trigger_type: str,
) -> ScanJob:
    """Insert a new queued scan job scoped to organization_id."""
    job = ScanJob(
        organization_id=organization_id,
        domain_id=domain_id,
        trigger_type=trigger_type,
        status="queued",
    )
    session.add(job)
    await session.flush()
    await session.refresh(job)
    return job


async def get_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
) -> ScanJob | None:
    """Fetch a single scan job strictly scoped to organization_id."""
    stmt = select(ScanJob).where(
        ScanJob.organization_id == organization_id,
        ScanJob.id == scan_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_scan_jobs(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID | None = None,
    cursor: datetime | None = None,
    limit: int = 20,
) -> list[ScanJob]:
    """List tenant-scoped scan jobs ordered newest-first with created_at cursor pagination."""
    stmt = select(ScanJob).where(ScanJob.organization_id == organization_id)
    if domain_id is not None:
        stmt = stmt.where(ScanJob.domain_id == domain_id)
    if cursor is not None:
        stmt = stmt.where(ScanJob.created_at < cursor)
    stmt = stmt.order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def cancel_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
) -> ScanJob | None:
    """Atomically transition a queued/running scan to cancelled; raise conflict if terminal."""
    stmt = (
        select(ScanJob)
        .where(
            ScanJob.organization_id == organization_id,
            ScanJob.id == scan_id,
        )
        .with_for_update()
    )
    job = (await session.execute(stmt)).scalar_one_or_none()
    if job is None:
        return None
    if job.status not in _ACTIVE_SCAN_STATUSES:
        raise ScanStateConflictError(
            f"Scan job '{scan_id}' cannot be cancelled from terminal status '{job.status}'.",
        )
    job.status = "cancelled"
    job.completed_at = datetime.now(UTC)
    await session.flush()
    await session.refresh(job)
    return job


async def mark_scan_failed(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
    *,
    error_code: str,
    error_message: str,
) -> ScanJob | None:
    """Mark a tenant-scoped scan job as failed with a structured error code."""
    job = await get_scan_job(session, organization_id, scan_id)
    if job is None:
        return None
    job.status = "failed"
    job.error_code = error_code
    job.error_message = error_message
    job.completed_at = datetime.now(UTC)
    await session.flush()
    await session.refresh(job)
    return job


async def list_findings_for_scan(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
    *,
    severity: str | None = None,
    status: str | None = None,
    limit: int = 50,
) -> list[Finding]:
    """List findings for scan_id ordered by severity priority then first_seen_at DESC."""
    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=5)
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        or_(Finding.last_scan_id == scan_id, Finding.first_scan_id == scan_id),
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    stmt = stmt.order_by(severity_rank.asc(), Finding.first_seen_at.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def list_assets_for_domain(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    limit: int = 100,
) -> list[Asset]:
    """List discovered assets for domain_id scoped to organization_id."""
    stmt = (
        select(Asset)
        .where(
            Asset.organization_id == organization_id,
            Asset.domain_id == domain_id,
        )
        .order_by(Asset.last_seen_at.desc())
        .limit(limit)
    )
    return list((await session.execute(stmt)).scalars().all())
