"""Liveness and readiness probe endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_app_settings
from app.core.redis import AsyncRedisClient, get_redis, ping_redis
from app.schemas.health import HealthResponse, ReadyResponse

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthResponse, status_code=status.HTTP_200_OK)
async def healthz() -> HealthResponse:
    """Process liveness probe (zero external dependencies)."""
    return HealthResponse(status="ok")


@router.get(
    "/readyz",
    response_model=ReadyResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": ReadyResponse,
            "description": "Redis dependency is unreachable.",
        }
    },
)
async def readyz(
    redis_client: Annotated[AsyncRedisClient, Depends(get_redis)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ReadyResponse | JSONResponse:
    """Readiness probe verifying live Redis PING."""
    is_redis_ready = await ping_redis(
        redis_client,
        timeout_seconds=settings.redis_ping_timeout_seconds,
    )
    if not is_redis_ready:
        payload = ReadyResponse(status="not_ready", redis="unreachable")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return ReadyResponse(status="ready", redis="ok")
