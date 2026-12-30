"""Tenant-scoped Attack Surface Asset Inventory repository (INV-02)."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset


def _escape_like_pattern(raw: str) -> str:
    """Escape SQL LIKE/ILIKE wildcards (%, _, \\) to prevent wildcard pattern injection."""
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def list_domain_assets(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    is_active: bool | None = None,
    tech: str | None = None,
    q: str | None = None,
    cursor: UUID | None = None,
    limit: int = 25,
) -> tuple[list[Asset], UUID | None]:
    """List tenant-scoped domain assets with deterministic UUID cursor pagination."""
    stmt = select(Asset).where(
        Asset.organization_id == organization_id,
        Asset.domain_id == domain_id,
    )
    if is_active is not None:
        stmt = stmt.where(Asset.is_active.is_(is_active))
    if tech is not None and tech.strip():
        clean_tech = tech.strip().lower()
        stmt = stmt.where(Asset.tech_stack.contains([clean_tech]))
    if q is not None and q.strip():
        escaped = _escape_like_pattern(q.strip())
        stmt = stmt.where(Asset.value.ilike(f"%{escaped}%", escape="\\"))
    if cursor is not None:
        stmt = stmt.where(Asset.id > cursor)

    stmt = stmt.order_by(Asset.id.asc()).limit(limit + 1)
    rows = list((await session.execute(stmt)).scalars().all())
    if len(rows) > limit:
        page = rows[:limit]
        return (page, page[-1].id)
    return (rows, None)


async def get_domain_asset_summary(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    now_utc: datetime | None = None,
) -> tuple[int, int, int, list[str]]:
    """Compute (total_assets, active_assets, expiring_tls_soon, unique_technologies)."""
    reference_now = now_utc if now_utc is not None else datetime.now(UTC)
    expiry_cutoff = reference_now + timedelta(days=30)

    stmt = select(
        Asset.is_active,
        Asset.tls_expires_at,
        Asset.tech_stack,
    ).where(
        Asset.organization_id == organization_id,
        Asset.domain_id == domain_id,
    )
    rows = (await session.execute(stmt)).all()

    total_assets = len(rows)
    active_assets = 0
    expiring_tls_soon = 0
    tech_tags: set[str] = set()

    for row in rows:
        is_act = bool(row.is_active)
        if is_act:
            active_assets += 1
            expires_at: datetime | None = row.tls_expires_at
            if expires_at is not None:
                expires_utc = (
                    expires_at.astimezone(UTC)
                    if expires_at.tzinfo is not None
                    else expires_at.replace(tzinfo=UTC)
                )
                if expires_utc <= expiry_cutoff:
                    expiring_tls_soon += 1
        raw_stack = row.tech_stack
        if isinstance(raw_stack, list):
            for tag in raw_stack:
                cleaned = str(tag).strip().lower()
                if cleaned:
                    tech_tags.add(cleaned)

    return (total_assets, active_assets, expiring_tls_soon, sorted(tech_tags))
