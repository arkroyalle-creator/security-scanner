"""Async Redis client factory, FastAPI dependencies, and liveness probe helper."""

import asyncio
import inspect
from collections.abc import Awaitable
from typing import Any, Protocol, runtime_checkable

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


@runtime_checkable
class AsyncRedisEvalProtocol(Protocol):
    """Minimal async Redis protocol for atomic Lua script execution."""

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Awaitable[Any] | Any:
        """Execute a Lua script atomically on Redis."""


@runtime_checkable
class AsyncRedisCacheProtocol(Protocol):
    """Minimal async Redis protocol for string key/value caching."""

    def get(self, name: str) -> Awaitable[Any] | Any:
        """Fetch a cached string value by key."""

    def set(self, name: str, value: str, ex: int | None = None) -> Awaitable[Any] | Any:
        """Store a cached string value with optional TTL in seconds."""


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


def get_redis_eval(request: Request) -> AsyncRedisEvalProtocol:
    """FastAPI dependency returning the app-scoped Redis client supporting Lua eval."""
    client = getattr(request.app.state, "redis", None)
    if not isinstance(client, AsyncRedisEvalProtocol):
        raise RuntimeError("Redis eval client is not initialized on app.state")
    return client


def get_redis_cache(request: Request) -> AsyncRedisCacheProtocol:
    """FastAPI dependency returning the app-scoped Redis cache client."""
    client = getattr(request.app.state, "redis", None)
    if not isinstance(client, AsyncRedisCacheProtocol):
        raise RuntimeError("Redis cache client is not initialized on app.state")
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
