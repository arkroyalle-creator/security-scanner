"""Atomic Redis sliding-window rate limiter using sorted sets and Lua (fail-closed)."""

import inspect
import time
import uuid
from dataclasses import dataclass
from typing import Annotated, Protocol, runtime_checkable

from fastapi import Depends
from redis.exceptions import RedisError

from app.core.logging import get_logger
from app.core.redis import AsyncRedisEvalProtocol, get_redis_eval

logger = get_logger(__name__)

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

local window_start = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)

local current_count = redis.call('ZCARD', key)
if current_count < limit then
    redis.call('ZADD', key, now_ms, member)
    redis.call('PEXPIRE', key, window_ms)
    local remaining = limit - current_count - 1
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_ms = window_ms
    if oldest[2] ~= nil then
        reset_ms = math.max(1000, tonumber(oldest[2]) + window_ms - now_ms)
    end
    return {1, remaining, math.ceil(reset_ms / 1000)}
else
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_ms = window_ms
    if oldest[2] ~= nil then
        reset_ms = math.max(1000, tonumber(oldest[2]) + window_ms - now_ms)
    end
    return {0, 0, math.ceil(reset_ms / 1000)}
end
"""


@dataclass(frozen=True)
class RateLimitResult:
    """Decision and standard X-RateLimit header metadata."""

    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int


class RateLimitExceededError(Exception):
    """Raised when a caller exceeds the configured sliding-window quota (HTTP 429)."""

    def __init__(
        self,
        result: RateLimitResult,
        detail: str = "Rate limit exceeded. Please retry later.",
    ) -> None:
        super().__init__(detail)
        self.result = result
        self.detail = detail


class ServiceUnavailableError(Exception):
    """Raised when a critical guardrail dependency (e.g., Redis) fails closed (HTTP 503)."""

    def __init__(self, detail: str = "Service temporarily unavailable.") -> None:
        super().__init__(detail)
        self.detail = detail


@runtime_checkable
class RateLimiterProtocol(Protocol):
    """Injectable rate-limiter protocol for thin HTTP handlers."""

    async def enforce(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        """Check and record a request; raise RateLimitExceededError if over quota."""


class SlidingWindowRateLimiter:
    """Atomic Redis ZSET sliding-window rate limiter (fail-closed on Redis errors)."""

    def __init__(self, redis_client: AsyncRedisEvalProtocol) -> None:
        self._redis = redis_client

    async def check(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        """Atomically evaluate and record a sliding-window hit in Redis."""
        key = f"ratelimit:{scope}:{identifier}"
        now_ms = int(time.time() * 1000)
        window_ms = window_seconds * 1000
        member = f"{now_ms}:{uuid.uuid4().hex}"

        try:
            raw = self._redis.eval(
                _SLIDING_WINDOW_LUA,
                1,
                key,
                now_ms,
                window_ms,
                limit,
                member,
            )
            result = await raw if inspect.isawaitable(raw) else raw
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("rate_limit_redis_error", scope=scope, error_type=type(exc).__name__)
            raise ServiceUnavailableError(
                "Rate limiting backend is temporarily unavailable.",
            ) from exc

        if not isinstance(result, (list, tuple)) or len(result) != 3:
            logger.warning("rate_limit_unexpected_lua_result", scope=scope)
            raise ServiceUnavailableError("Rate limiting backend returned an invalid response.")

        allowed = bool(int(result[0]))
        remaining = max(0, int(result[1]))
        reset_after_seconds = max(1, int(result[2]))
        return RateLimitResult(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=reset_after_seconds,
        )

    async def enforce(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        """Check rate limit and raise RateLimitExceededError if disallowed."""
        decision = await self.check(
            scope=scope,
            identifier=identifier,
            limit=limit,
            window_seconds=window_seconds,
        )
        if not decision.allowed:
            raise RateLimitExceededError(decision)
        return decision


def get_rate_limiter(
    redis_client: Annotated[AsyncRedisEvalProtocol, Depends(get_redis_eval)],
) -> SlidingWindowRateLimiter:
    """FastAPI dependency constructing the Redis sliding-window rate limiter."""
    return SlidingWindowRateLimiter(redis_client)
