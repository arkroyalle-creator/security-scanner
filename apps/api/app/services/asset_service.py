"""Tenant-scoped Attack Surface Asset Inventory service (strict 3-layer boundary)."""

from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import asset_repo, domain_repo
from app.db.session import get_db
from app.models.asset import Asset
from app.schemas.asset import AssetInventoryResponse, AssetInventorySummary, AssetItem
from app.services.exceptions import DomainNotFoundError


def extract_asset_hostname(value: str) -> str:
    """Extract canonical hostname from a URL or bare asset value."""
    stripped = value.strip()
    if "://" in stripped:
        parsed = urlsplit(stripped)
        if parsed.hostname:
            return parsed.hostname.lower()
    return stripped.lower()


def compute_tls_days_remaining(
    tls_expires_at: datetime | None,
    *,
    now_utc: datetime | None = None,
) -> int | None:
    """Return whole days until TLS expiry (negative if expired, None if unavailable)."""
    if tls_expires_at is None:
        return None
    reference = now_utc if now_utc is not None else datetime.now(UTC)
    expires_utc = (
        tls_expires_at.astimezone(UTC)
        if tls_expires_at.tzinfo is not None
        else tls_expires_at.replace(tzinfo=UTC)
    )
    return (expires_utc - reference).days


def _to_asset_item(asset: Asset, *, now_utc: datetime) -> AssetItem:
    ips = [str(ip) for ip in asset.ip_addresses] if isinstance(asset.ip_addresses, list) else []
    ports: list[int] = []
    if isinstance(asset.ports, list):
        for raw_port in asset.ports:
            try:
                ports.append(int(raw_port))
            except (TypeError, ValueError):
                continue
    stack = (
        [str(tag).strip().lower() for tag in asset.tech_stack if str(tag).strip()]
        if isinstance(asset.tech_stack, list)
        else []
    )
    return AssetItem(
        id=asset.id,
        domain_id=asset.domain_id,
        asset_type=asset.asset_type,
        value=asset.value,
        hostname=extract_asset_hostname(asset.value),
        ip_addresses=ips,
        ports=ports,
        http_status=asset.http_status,
        page_title=asset.page_title,
        tech_stack=stack,
        tls_issuer=asset.tls_issuer,
        tls_expires_at=asset.tls_expires_at,
        tls_days_remaining=compute_tls_days_remaining(asset.tls_expires_at, now_utc=now_utc),
        is_active=asset.is_active,
        first_seen_at=asset.first_seen_at,
        last_seen_at=asset.last_seen_at,
    )


class AssetService:
    """Provides tenant-isolated EASM asset inventory and summary metrics."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_domain_assets(
        self,
        auth: AuthContext,
        domain_id: UUID,
        *,
        is_active: bool | None = None,
        tech: str | None = None,
        q: str | None = None,
        cursor: UUID | None = None,
        limit: int = 25,
    ) -> AssetInventoryResponse:
        """Verify domain ownership and return summarized + paginated attack surface assets."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        now_utc = datetime.now(UTC)
        total, active, expiring_soon, unique_tech = await asset_repo.get_domain_asset_summary(
            self._session,
            auth.organization_id,
            domain_id,
            now_utc=now_utc,
        )
        rows, next_cursor = await asset_repo.list_domain_assets(
            self._session,
            auth.organization_id,
            domain_id,
            is_active=is_active,
            tech=tech,
            q=q,
            cursor=cursor,
            limit=limit,
        )

        return AssetInventoryResponse(
            domain_id=domain.id,
            hostname=domain.hostname,
            summary=AssetInventorySummary(
                total_assets=total,
                active_assets=active,
                expiring_tls_soon=expiring_soon,
                unique_technologies=unique_tech,
            ),
            items=[_to_asset_item(asset, now_utc=now_utc) for asset in rows],
            next_cursor=next_cursor,
        )


def get_asset_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> AssetService:
    """FastAPI dependency assembling AssetService (keeps api/v1 free of SQLAlchemy)."""
    return AssetService(session=session)
