"""Tenant-scoped organization purge repository (INV-11)."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.org_purge_job import OrgPurgeJob
from app.models.organization import Organization


async def mark_org_purge_requested(
    session: AsyncSession,
    organization_id: UUID,
    *,
    requested_at: datetime,
) -> Organization | None:
    """Row-lock organization and transition purge_state to 'requested'."""
    result = await session.execute(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
    )
    org = result.scalar_one_or_none()
    if org is None:
        return None
    if org.purge_requested_at is None:
        org.purge_requested_at = requested_at
    if org.purge_state is None:
        org.purge_state = "requested"
    await session.flush()
    await session.refresh(org)
    return org


async def get_or_create_purge_job(
    session: AsyncSession,
    organization_id: UUID,
    *,
    requested_by: UUID | None,
    idempotency_key: str,
) -> tuple[OrgPurgeJob, bool]:
    """Idempotently retrieve or insert an org_purge_jobs record by idempotency_key."""
    existing = (
        await session.execute(
            select(OrgPurgeJob).where(OrgPurgeJob.idempotency_key == idempotency_key)
        )
    ).scalar_one_or_none()
    if existing is not None:
        return (existing, False)

    job = OrgPurgeJob(
        organization_id=organization_id,
        requested_by=requested_by,
        state="requested",
        steps_completed={},
        idempotency_key=idempotency_key,
    )
    session.add(job)
    await session.flush()
    await session.refresh(job)
    return (job, True)
