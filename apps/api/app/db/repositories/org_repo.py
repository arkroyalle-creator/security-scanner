"""Tenant-scoped organization settings and RBAC membership repository (INV-02)."""

from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.organization import Organization, OrganizationMember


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
    stmt = (
        update(Organization)
        .where(Organization.id == organization_id)
        .values(report_language=report_language)
        .returning(Organization)
    )
    return (await session.execute(stmt)).scalar_one_or_none()
