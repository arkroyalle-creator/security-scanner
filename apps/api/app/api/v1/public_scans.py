"""Thin public HTTP v1 route for the 5-second passive security checker (zero SQLAlchemy)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.circuit_breaker import assert_queue_capacity
from app.core.config import Settings, get_app_settings
from app.core.metrics import PrometheusMetricsRegistry, get_metrics_registry
from app.core.rate_limit import RateLimiterProtocol, get_rate_limiter
from app.core.redis import AsyncRedisClient, get_redis
from app.schemas.public_scan import PublicInstantCheckRequest, PublicInstantCheckResponse
from app.services.public_scan_service import PublicScanService, get_public_scan_service

router = APIRouter(prefix="/public", tags=["public"])

_RATE_LIMIT_SCOPE = "public_instant_check"
_RATE_LIMIT_WINDOW_SECONDS = 3600


def _extract_requester_ip(request: Request) -> str:
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


@router.post(
    "/instant-check",
    response_model=PublicInstantCheckResponse,
    status_code=status.HTTP_200_OK,
)
async def public_instant_check(
    payload: PublicInstantCheckRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    redis_client: Annotated[AsyncRedisClient, Depends(get_redis)],
    metrics: Annotated[PrometheusMetricsRegistry, Depends(get_metrics_registry)],
    rate_limiter: Annotated[RateLimiterProtocol, Depends(get_rate_limiter)],
    service: Annotated[PublicScanService, Depends(get_public_scan_service)],
) -> PublicInstantCheckResponse:
    """Run a strictly passive, rate-limited 5-second HTTP/TLS security hygiene check."""
    await assert_queue_capacity(
        redis_client,
        queue_name="fast",
        max_depth=settings.max_queue_depth,
        retry_after_seconds=settings.circuit_breaker_retry_after_seconds,
        metrics=metrics,
    )

    client_ip = _extract_requester_ip(request)
    decision = await rate_limiter.enforce(
        scope=_RATE_LIMIT_SCOPE,
        identifier=client_ip,
        limit=settings.public_scan_rate_limit_per_hour,
        window_seconds=_RATE_LIMIT_WINDOW_SECONDS,
    )

    result = await service.run_instant_check(
        raw_hostname=payload.hostname,
        client_ip=client_ip,
    )

    response.headers["X-RateLimit-Limit"] = str(decision.limit)
    response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
    response.headers["X-RateLimit-Reset"] = str(decision.reset_after_seconds)
    return result
