"""Thin HTTP v1 controller for Domain Security Score Trends (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.core.auth import AuthContext, require_org_role_or_api_key
from app.schemas.trend import DomainTrendsResponse
from app.services.trend_service import TrendService, get_trend_service

router = APIRouter(prefix="/orgs/{org_id}/domains/{domain_id}/trends", tags=["trends"])


@router.get(
    "",
    response_model=DomainTrendsResponse,
    status_code=status.HTTP_200_OK,
)
async def get_domain_trends(
    domain_id: UUID,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("viewer", "findings:read")),
    ],
    service: Annotated[TrendService, Depends(get_trend_service)],
    limit: Annotated[int, Query(ge=1, le=52)] = 12,
) -> DomainTrendsResponse:
    """Return chronological completed scan score trends and open severity breakdown."""
    return await service.get_domain_trends(auth, domain_id, limit=limit)
