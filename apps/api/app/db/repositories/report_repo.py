"""Tenant-scoped scan_reports repository (organization_id mandatory first argument)."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_report import ScanReport


async def get_scan_report(
    session: AsyncSession,
    organization_id: UUID,
    scan_job_id: UUID,
    *,
    report_format: str = "pdf",
) -> ScanReport | None:
    """Fetch a generated report row scoped strictly to organization_id and scan_job_id."""
    result = await session.execute(
        select(ScanReport).where(
            ScanReport.organization_id == organization_id,
            ScanReport.scan_job_id == scan_job_id,
            ScanReport.format == report_format,
        )
    )
    return result.scalar_one_or_none()
