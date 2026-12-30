"""Thin HTTP v1 controller for Attack Surface Asset Inventory (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.core.auth import AuthContext, require_org_role_or_api_key
from app.schemas.asset import AssetInventoryResponse
from app.services.asset_service import AssetService, get_asset_service

router = APIRouter(prefix="/orgs/{org_id}/domains/{domain_id}/assets", tags=["assets"])


@router.get(
    "",
    response_model=AssetInventoryResponse,
    status_code=status.HTTP_200_OK,
)
async def list_domain_assets(
    domain_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[AssetService, Depends(get_asset_service)],
    is_active: Annotated[bool | None, Query()] = None,
    tech: Annotated[str | None, Query(max_length=64)] = None,
    q: Annotated[str | None, Query(max_length=120)] = None,
    cursor: Annotated[UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> AssetInventoryResponse:
    """List tenant-scoped discovered assets with summary KPIs, filters, and cursor pagination."""
    return await service.list_domain_assets(
        auth,
        domain_id,
        is_active=is_active,
        tech=tech,
        q=q,
        cursor=cursor,
        limit=limit,
    )
