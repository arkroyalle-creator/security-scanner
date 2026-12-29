"""Liveness and readiness probe endpoints."""

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_app_settings
from app.core.redis import AsyncRedisClient, get_redis, ping_redis
from app.db.session import AsyncDbPinger, get_db_pinger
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
            "description": "Redis or PostgreSQL dependency is unreachable.",
        }
    },
)
async def readyz(
    redis_client: Annotated[AsyncRedisClient, Depends(get_redis)],
    db_pinger: Annotated[AsyncDbPinger, Depends(get_db_pinger)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ReadyResponse | JSONResponse:
    """Readiness probe verifying live Redis PING and PostgreSQL SELECT 1."""
    is_redis_ready, is_postgres_ready = await asyncio.gather(
        ping_redis(redis_client, timeout_seconds=settings.redis_ping_timeout_seconds),
        db_pinger.ping(timeout_seconds=settings.db_ping_timeout_seconds),
    )

    redis_state: Literal["ok", "unreachable"] = "ok" if is_redis_ready else "unreachable"
    postgres_state: Literal["ok", "unreachable"] = "ok" if is_postgres_ready else "unreachable"

    if not (is_redis_ready and is_postgres_ready):
        payload = ReadyResponse(
            status="not_ready",
            redis=redis_state,
            postgres=postgres_state,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return ReadyResponse(status="ready", redis="ok", postgres="ok")
