"""Tenant-scoped Score Trend & Open Severity Breakdown repository (INV-02)."""

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.finding import Finding
from app.models.scan_job import ScanJob


async def list_domain_score_trends(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    limit: int = 12,
) -> tuple[list[ScanJob], int | None, int]:
    """Fetch the latest completed scans in chronological order (oldest -> newest).

    Returns (chronological_jobs, prior_score_before_window, total_completed_scans).
    """
    base_filter = (
        ScanJob.organization_id == organization_id,
        ScanJob.domain_id == domain_id,
        ScanJob.status == "completed",
        ScanJob.score.is_not(None),
    )

    total_completed = int(
        (await session.execute(select(func.count(ScanJob.id)).where(*base_filter))).scalar_one()
    )
    if total_completed == 0:
        return ([], None, 0)

    order_ts = func.coalesce(ScanJob.completed_at, ScanJob.created_at)
    stmt = (
        select(ScanJob)
        .where(*base_filter)
        .order_by(order_ts.desc(), ScanJob.id.desc())
        .limit(limit + 1)
    )
    desc_rows = list((await session.execute(stmt)).scalars().all())

    prior_score: int | None = None
    if len(desc_rows) > limit:
        prior_score = desc_rows[limit].score
        desc_rows = desc_rows[:limit]

    chronological = list(reversed(desc_rows))
    return (chronological, prior_score, total_completed)


async def get_open_severity_breakdown(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
) -> dict[str, int]:
    """Group currently open findings by severity strictly scoped to (organization_id, domain_id)."""
    stmt = (
        select(Finding.severity, func.count(Finding.id))
        .where(
            Finding.organization_id == organization_id,
            Finding.domain_id == domain_id,
            Finding.status == "open",
        )
        .group_by(Finding.severity)
    )
    rows = (await session.execute(stmt)).all()
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    for severity, count in rows:
        key = str(severity).lower()
        if key in counts:
            counts[key] = int(count)
    return counts
