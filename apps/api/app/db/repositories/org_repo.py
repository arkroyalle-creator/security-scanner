"""Tenant-scoped organization settings, usage, and RBAC membership repository (INV-02)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_key import ApiKey
from app.models.domain import Domain
from app.models.organization import Organization, OrganizationMember
from app.models.scan_job import ScanJob


async def get_org_and_membership(
    session: AsyncSession,
    organization_id: UUID,
    user_id: UUID,
) -> tuple[Organization, OrganizationMember] | None:
    """Fetch an organization and a specific user's membership in a single scoped query."""
    stmt = (
        select(Organization, OrganizationMember)
        .join(
            OrganizationMember,
            OrganizationMember.organization_id == Organization.id,
        )
        .where(
            Organization.id == organization_id,
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == user_id,
        )
    )
    row = (await session.execute(stmt)).first()
    if row is None:
        return None
    return (row[0], row[1])


async def get_organization_for_update(
    session: AsyncSession,
    organization_id: UUID,
) -> Organization | None:
    """Acquire a row lock on the organization to serialize quota checks."""
    stmt = (
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def get_org_settings(
    session: AsyncSession,
    organization_id: UUID,
) -> Organization | None:
    """Fetch the tenant organization row for settings reads."""
    stmt = select(Organization).where(Organization.id == organization_id)
    return (await session.execute(stmt)).scalar_one_or_none()


async def update_org_report_language(
    session: AsyncSession,
    organization_id: UUID,
    report_language: str,
) -> Organization | None:
    """Update organization report_language and return the refreshed ORM row."""
    return await update_org_settings(
        session,
        organization_id,
        values={"report_language": report_language},
    )


async def update_org_settings(
    session: AsyncSession,
    organization_id: UUID,
    *,
    values: dict[str, Any],
) -> Organization | None:
    """Atomically update allowed organization preference/branding columns."""
    stmt = (
        update(Organization)
        .where(Organization.id == organization_id)
        .values(**values)
        .returning(Organization)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def get_org_usage_counts(
    session: AsyncSession,
    organization_id: UUID,
    *,
    month_start: datetime,
) -> tuple[int, int, int]:
    """Return (domains_used, scans_used_this_month, active_api_keys) scoped to organization_id."""
    domains_used = int(
        (
            await session.execute(
                select(func.count(Domain.id)).where(
                    Domain.organization_id == organization_id,
                )
            )
        ).scalar_one()
    )
    scans_used_this_month = int(
        (
            await session.execute(
                select(func.count(ScanJob.id)).where(
                    ScanJob.organization_id == organization_id,
                    ScanJob.created_at >= month_start,
                )
            )
        ).scalar_one()
    )
    active_api_keys = int(
        (
            await session.execute(
                select(func.count(ApiKey.id)).where(
                    ApiKey.organization_id == organization_id,
                    ApiKey.revoked_at.is_(None),
                )
            )
        ).scalar_one()
    )
    return (domains_used, scans_used_this_month, active_api_keys)
