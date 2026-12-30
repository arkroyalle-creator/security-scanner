"""Tenant-scoped organization membership and seat-count repository (INV-02)."""

from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.organization import OrganizationMember


async def list_org_members(
    session: AsyncSession,
    organization_id: UUID,
) -> list[OrganizationMember]:
    """List all members belonging to organization_id ordered oldest-first."""
    stmt = (
        select(OrganizationMember)
        .where(OrganizationMember.organization_id == organization_id)
        .order_by(OrganizationMember.created_at.asc(), OrganizationMember.id.asc())
    )
    return list((await session.execute(stmt)).scalars().all())


async def get_org_member(
    session: AsyncSession,
    organization_id: UUID,
    member_id: UUID,
) -> OrganizationMember | None:
    """Fetch a single membership row strictly scoped to organization_id."""
    stmt = select(OrganizationMember).where(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.id == member_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def get_org_member_by_user(
    session: AsyncSession,
    organization_id: UUID,
    user_id: UUID,
) -> OrganizationMember | None:
    """Look up a membership row by (organization_id, user_id)."""
    stmt = select(OrganizationMember).where(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.user_id == user_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def count_org_members(
    session: AsyncSession,
    organization_id: UUID,
) -> int:
    """Return total active seat count for organization_id."""
    stmt = select(func.count(OrganizationMember.id)).where(
        OrganizationMember.organization_id == organization_id,
    )
    return int((await session.execute(stmt)).scalar_one())


async def count_org_owners(
    session: AsyncSession,
    organization_id: UUID,
) -> int:
    """Return total owner count for organization_id to guard against last-owner lockout."""
    stmt = select(func.count(OrganizationMember.id)).where(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.role == "owner",
    )
    return int((await session.execute(stmt)).scalar_one())


async def create_org_member(
    session: AsyncSession,
    organization_id: UUID,
    *,
    user_id: UUID,
    role: str,
) -> OrganizationMember:
    """Insert a new tenant-scoped organization membership row."""
    member = OrganizationMember(
        organization_id=organization_id,
        user_id=user_id,
        role=role,
    )
    session.add(member)
    await session.flush()
    await session.refresh(member)
    return member


async def update_org_member_role(
    session: AsyncSession,
    organization_id: UUID,
    member_id: UUID,
    *,
    role: str,
) -> OrganizationMember | None:
    """Update a member's RBAC role strictly scoped to organization_id."""
    member = await get_org_member(session, organization_id, member_id)
    if member is None:
        return None
    member.role = role
    await session.flush()
    await session.refresh(member)
    return member


async def delete_org_member(
    session: AsyncSession,
    organization_id: UUID,
    member_id: UUID,
) -> bool:
    """Delete a membership row strictly scoped to organization_id."""
    stmt = (
        delete(OrganizationMember)
        .where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.id == member_id,
        )
        .returning(OrganizationMember.id)
    )
    deleted_id = (await session.execute(stmt)).scalar_one_or_none()
    return deleted_id is not None
