"""Tenant-scoped api_keys repository (organization_id mandatory first argument)."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_key import ApiKey


async def create_api_key(
    session: AsyncSession,
    organization_id: UUID,
    *,
    name: str,
    key_prefix: str,
    key_hash: str,
    scopes: list[str],
) -> ApiKey:
    """Persist a SHA-256 hashed API key strictly scoped to organization_id."""
    key = ApiKey(
        organization_id=organization_id,
        name=name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=scopes,
    )
    session.add(key)
    await session.flush()
    await session.refresh(key)
    return key


async def list_api_keys(
    session: AsyncSession,
    organization_id: UUID,
    *,
    limit: int = 100,
) -> list[ApiKey]:
    """List API keys belonging to organization_id ordered newest first."""
    result = await session.execute(
        select(ApiKey)
        .where(ApiKey.organization_id == organization_id)
        .order_by(desc(ApiKey.created_at), desc(ApiKey.id))
        .limit(limit)
    )
    return list(result.scalars().all())


async def get_api_key(
    session: AsyncSession,
    organization_id: UUID,
    key_id: UUID,
) -> ApiKey | None:
    """Fetch a single API key strictly scoped to organization_id."""
    result = await session.execute(
        select(ApiKey).where(
            ApiKey.organization_id == organization_id,
            ApiKey.id == key_id,
        )
    )
    return result.scalar_one_or_none()


async def revoke_api_key(
    session: AsyncSession,
    organization_id: UUID,
    key_id: UUID,
    *,
    revoked_at: datetime,
) -> ApiKey | None:
    """Mark an organization's API key as revoked; returns None if not found."""
    result = await session.execute(
        select(ApiKey)
        .where(
            ApiKey.organization_id == organization_id,
            ApiKey.id == key_id,
        )
        .with_for_update()
    )
    key = result.scalar_one_or_none()
    if key is None:
        return None
    if key.revoked_at is None:
        key.revoked_at = revoked_at
        await session.flush()
        await session.refresh(key)
    return key
