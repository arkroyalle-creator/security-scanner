"""Tenant-scoped organization and RBAC membership repository (INV-02)."""

from uuid import UUID

from sqlalchemy import select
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
