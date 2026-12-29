"""Async Redis client factory, FastAPI dependency, and liveness probe helper."""

import asyncio
import inspect
from collections.abc import Awaitable
from typing import Protocol, runtime_checkable

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)


@runtime_checkable
class AsyncRedisClient(Protocol):
    """Minimal async Redis protocol for readiness probes and DI test doubles."""

    def ping(self) -> Awaitable[bool] | bool:
        """Issue a Redis PING command."""

    async def aclose(self) -> None:
        """Close underlying connections cleanly."""


def create_redis_client(settings: Settings) -> Redis:
    """Create a non-blocking redis.asyncio client from validated Settings."""
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=settings.redis_ping_timeout_seconds,
        socket_timeout=settings.redis_ping_timeout_seconds,
    )
    return client


def get_redis(request: Request) -> AsyncRedisClient:
    """FastAPI dependency returning the app-scoped async Redis client."""
    client = getattr(request.app.state, "redis", None)
    if not isinstance(client, AsyncRedisClient):
        raise RuntimeError("Redis client is not initialized on app.state")
    return client


async def ping_redis(client: AsyncRedisClient, timeout_seconds: float) -> bool:
    """Verify live Redis connectivity via PING within a bounded timeout."""
    try:
        raw_result = client.ping()
        if inspect.isawaitable(raw_result):
            pong = await asyncio.wait_for(raw_result, timeout=timeout_seconds)
            return bool(pong)
        return bool(raw_result)
    except (RedisError, OSError, TimeoutError) as exc:
        logger.warning("redis_ping_failed", error_type=type(exc).__name__)
        return False
