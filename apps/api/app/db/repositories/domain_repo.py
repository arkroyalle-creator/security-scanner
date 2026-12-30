"""Tenant-scoped domain repository (INV-02: organization_id mandatory on every method)."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.domain import Domain


async def count_domains(session: AsyncSession, organization_id: UUID) -> int:
    """Return total domain count belonging to organization_id."""
    stmt = select(func.count(Domain.id)).where(Domain.organization_id == organization_id)
    count = (await session.execute(stmt)).scalar_one()
    return int(count)


async def get_by_id(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
) -> Domain | None:
    """Fetch a single domain strictly scoped to organization_id."""
    stmt = select(Domain).where(
        Domain.organization_id == organization_id,
        Domain.id == domain_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def get_by_hostname(
    session: AsyncSession,
    organization_id: UUID,
    hostname: str,
) -> Domain | None:
    """Fetch a domain by normalized hostname strictly scoped to organization_id."""
    stmt = select(Domain).where(
        Domain.organization_id == organization_id,
        Domain.hostname == hostname,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_domains(
    session: AsyncSession,
    organization_id: UUID,
    *,
    limit: int = 25,
    cursor: UUID | None = None,
) -> list[Domain]:
    """List domains for organization_id using deterministic UUID cursor pagination."""
    stmt = select(Domain).where(Domain.organization_id == organization_id)
    if cursor is not None:
        stmt = stmt.where(Domain.id > cursor)
    stmt = stmt.order_by(Domain.id.asc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def create_domain(
    session: AsyncSession,
    organization_id: UUID,
    *,
    hostname: str,
    verification_token: str,
    scan_cadence: str,
    verification_method: str = "dns_txt",
) -> Domain:
    """Insert a new unverified domain scoped to organization_id."""
    domain = Domain(
        organization_id=organization_id,
        hostname=hostname,
        verification_token=verification_token,
        verification_method=verification_method,
        scan_cadence=scan_cadence,
    )
    session.add(domain)
    await session.flush()
    await session.refresh(domain)
    return domain


async def mark_verified(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    verified_at: datetime,
    expires_at: datetime,
    next_scan_at: datetime | None,
) -> Domain:
    """Mark a tenant-scoped domain as cryptographically verified."""
    domain = await get_by_id(session, organization_id, domain_id)
    if domain is None:
        raise LookupError(f"Domain {domain_id} not found for organization {organization_id}")

    domain.is_verified = True
    domain.verified_at = verified_at
    domain.verification_expires_at = expires_at
    domain.next_scan_at = next_scan_at
    await session.flush()
    await session.refresh(domain)
    return domain


async def update_domain_settings(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    scan_cadence: str,
    preferred_scan_hour_utc: int,
    verification_method: str,
    reset_verification: bool,
    next_scan_at: datetime | None,
) -> Domain | None:
    """Update a domain's schedule and verification method strictly scoped to organization_id."""
    domain = await get_by_id(session, organization_id, domain_id)
    if domain is None:
        return None

    domain.scan_cadence = scan_cadence
    domain.preferred_scan_hour_utc = preferred_scan_hour_utc
    domain.verification_method = verification_method
    if reset_verification:
        domain.is_verified = False
        domain.verified_at = None
        domain.verification_expires_at = None
        domain.next_scan_at = None
    else:
        domain.next_scan_at = next_scan_at

    await session.flush()
    await session.refresh(domain)
    return domain


async def delete_domain(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
) -> bool:
    """Delete a tenant-scoped domain; return True if a row was deleted."""
    stmt = (
        delete(Domain)
        .where(
            Domain.organization_id == organization_id,
            Domain.id == domain_id,
        )
        .returning(Domain.id)
    )
    deleted_id = (await session.execute(stmt)).scalar_one_or_none()
    return deleted_id is not None
