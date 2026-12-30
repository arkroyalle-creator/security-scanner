"""Two-tier Redis L1 + PostgreSQL L2 semantic AI remediation cache (ADR-006)."""

import hashlib
import inspect
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol, runtime_checkable
from uuid import UUID

from pydantic import ValidationError
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from scanner_worker.ai.base import AITriageInput, AITriageResult
from scanner_worker.db import ai_triage_cache_table
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

_REDIS_PREFIX = "ai:cache:"
CacheTier = Literal["cache_l1", "cache_l2"]


@runtime_checkable
class AsyncRedisCacheProtocol(Protocol):
    """Minimal async Redis cache protocol for L1 semantic cache."""

    def get(self, name: str) -> Awaitable[Any] | Any:
        """Fetch cached string by key."""

    def set(self, name: str, value: str, ex: int | None = None) -> Awaitable[Any] | Any:
        """Store cached string with TTL in seconds."""


def compute_normalized_hash(inp: AITriageInput) -> str:
    """Compute SHA-256 semantic signature from plugin, check, sorted tech stack, severity, lang."""
    tech_sig = ",".join(sorted(t.strip().lower() for t in inp.tech_stack if t.strip()))
    canonical = f"{inp.plugin_id}|{inp.check_id}|{tech_sig}|{inp.severity}|{inp.report_language}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_semantic_cache_key(inp: AITriageInput) -> str:
    """Return language-isolated versioned semantic cache key 'v1:<lang>:<sha256>'."""
    return f"v1:{inp.report_language}:{compute_normalized_hash(inp)}"


class TwoTierAICache:
    """L1 Redis + L2 PostgreSQL ai_triage_cache semantic remediation cache."""

    def __init__(
        self,
        *,
        redis_client: AsyncRedisCacheProtocol | None = None,
        ttl_seconds: int = 2_592_000,
    ) -> None:
        self._redis = redis_client
        self._ttl_seconds = ttl_seconds

    async def _read_l1(self, redis_key: str, *, expected_language: str) -> AITriageResult | None:
        if self._redis is None:
            return None
        try:
            raw = self._redis.get(redis_key)
            cached = await raw if inspect.isawaitable(raw) else raw
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("ai_cache_l1_read_failed", error_type=type(exc).__name__)
            return None
        if not isinstance(cached, str) or not cached:
            return None
        try:
            parsed = AITriageResult.model_validate_json(cached)
        except ValidationError:
            return None
        if parsed.language != expected_language:
            return None
        return parsed.model_copy(update={"triage_source": "cache"})

    async def _write_l1(self, redis_key: str, result: AITriageResult) -> None:
        if self._redis is None:
            return
        try:
            raw = self._redis.set(redis_key, result.model_dump_json(), ex=self._ttl_seconds)
            if inspect.isawaitable(raw):
                await raw
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("ai_cache_l1_write_failed", error_type=type(exc).__name__)

    async def get_with_tier(
        self,
        session: AsyncSession,
        inp: AITriageInput,
    ) -> tuple[AITriageResult, CacheTier] | None:
        """Check L1 Redis then L2 Postgres, returning (result, 'cache_l1'|'cache_l2') on hit."""
        cache_key = compute_semantic_cache_key(inp)
        redis_key = f"{_REDIS_PREFIX}{cache_key}"

        l1_hit = await self._read_l1(redis_key, expected_language=inp.report_language)
        if l1_hit is not None:
            return (l1_hit, "cache_l1")

        now = datetime.now(UTC)
        row = (
            await session.execute(
                select(ai_triage_cache_table.c.response_json).where(
                    ai_triage_cache_table.c.cache_key == cache_key,
                    ai_triage_cache_table.c.expires_at > now,
                )
            )
        ).first()
        if row is None:
            return None

        try:
            l2_parsed = AITriageResult.model_validate(row.response_json)
        except ValidationError:
            return None
        if l2_parsed.language != inp.report_language:
            return None
        l2_result = l2_parsed.model_copy(update={"triage_source": "cache"})

        await session.execute(
            update(ai_triage_cache_table)
            .where(ai_triage_cache_table.c.cache_key == cache_key)
            .values(hit_count=ai_triage_cache_table.c.hit_count + 1)
        )
        await session.flush()

        await self._write_l1(redis_key, l2_result)
        return (l2_result, "cache_l2")

    async def get(
        self,
        session: AsyncSession,
        inp: AITriageInput,
    ) -> AITriageResult | None:
        """Check L1 Redis first, then L2 PostgreSQL (incrementing hit_count & backfilling L1)."""
        hit = await self.get_with_tier(session, inp)
        return hit[0] if hit is not None else None

    async def set(
        self,
        session: AsyncSession,
        inp: AITriageInput,
        result: AITriageResult,
        *,
        origin_org_id: UUID | None = None,
    ) -> None:
        """Persist validated LLM result to L2 PostgreSQL and L1 Redis (never caches fallbacks)."""
        if result.triage_source in {"deterministic_fallback", "cache"}:
            return

        normalized_hash = compute_normalized_hash(inp)
        cache_key = compute_semantic_cache_key(inp)
        redis_key = f"{_REDIS_PREFIX}{cache_key}"
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=self._ttl_seconds)
        tagged_result = result.model_copy(update={"language": inp.report_language})
        payload = tagged_result.model_dump(mode="json")
        if origin_org_id is not None:
            # Tag L2 row for deterministic INV-11 tenant purge (run_org_purge_job).
            payload["origin_org_id"] = str(origin_org_id)

        upsert_stmt = (
            pg_insert(ai_triage_cache_table)
            .values(
                cache_key=cache_key,
                template_id=f"{inp.plugin_id}:{inp.check_id}",
                normalized_hash=normalized_hash,
                model_name=tagged_result.model_name,
                response_json=payload,
                hit_count=1,
                created_at=now,
                expires_at=expires_at,
            )
            .on_conflict_do_update(
                index_elements=["cache_key"],
                set_={
                    "model_name": tagged_result.model_name,
                    "response_json": payload,
                    "expires_at": expires_at,
                },
            )
        )
        await session.execute(upsert_stmt)
        await session.flush()

        await self._write_l1(redis_key, tagged_result)
