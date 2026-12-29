"""Orchestration service for the cached passive 5-second public security checker."""

import inspect
from datetime import timedelta
from typing import Annotated

from fastapi import Depends
from pydantic import ValidationError
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_app_settings
from app.core.guardrails.domain_validator import normalize_and_validate_hostname
from app.core.guardrails.ssrf import HostAddressResolverProtocol
from app.core.logging import get_logger
from app.core.redis import AsyncRedisCacheProtocol, get_redis_cache
from app.db.repositories import public_scan_repo
from app.db.session import get_db
from app.schemas.public_scan import PublicInstantCheckResponse
from app.services.domain_service import get_host_resolver
from app.services.passive_checker import (
    HTTPProbeProtocol,
    HttpxHTTPProbe,
    PassiveChecker,
    StdlibTLSInspector,
    TLSInspectorProtocol,
)

logger = get_logger(__name__)

_CACHE_KEY_PREFIX = "public_scan:v1:"


def get_tls_inspector() -> TLSInspectorProtocol:
    """DI provider for the passive stdlib TLS inspector."""
    return StdlibTLSInspector()


def get_http_probe() -> HTTPProbeProtocol:
    """DI provider for the passive header-only HTTPX probe."""
    return HttpxHTTPProbe()


def get_passive_checker(
    host_resolver: Annotated[HostAddressResolverProtocol, Depends(get_host_resolver)],
    tls_inspector: Annotated[TLSInspectorProtocol, Depends(get_tls_inspector)],
    http_probe: Annotated[HTTPProbeProtocol, Depends(get_http_probe)],
) -> PassiveChecker:
    """FastAPI dependency assembling PassiveChecker with injectable protocols."""
    return PassiveChecker(
        host_resolver=host_resolver,
        tls_inspector=tls_inspector,
        http_probe=http_probe,
    )


class PublicScanService:
    """Coordinates Redis caching, passive checks, and hashed-IP audit persistence."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        redis_cache: AsyncRedisCacheProtocol,
        checker: PassiveChecker,
        settings: Settings,
    ) -> None:
        self._session = session
        self._redis_cache = redis_cache
        self._checker = checker
        self._settings = settings

    async def _read_cache(self, cache_key: str) -> PublicInstantCheckResponse | None:
        try:
            raw = self._redis_cache.get(cache_key)
            cached_value = await raw if inspect.isawaitable(raw) else raw
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("public_scan_cache_read_failed", error_type=type(exc).__name__)
            return None

        if not isinstance(cached_value, str) or not cached_value:
            return None

        try:
            parsed = PublicInstantCheckResponse.model_validate_json(cached_value)
            return parsed.model_copy(update={"cached": True})
        except ValidationError:
            return None

    async def _write_cache(self, cache_key: str, response: PublicInstantCheckResponse) -> None:
        try:
            raw = self._redis_cache.set(
                cache_key,
                response.model_dump_json(),
                ex=self._settings.public_scan_cache_ttl_seconds,
            )
            if inspect.isawaitable(raw):
                await raw
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("public_scan_cache_write_failed", error_type=type(exc).__name__)

    async def run_instant_check(
        self,
        *,
        raw_hostname: str,
        client_ip: str,
    ) -> PublicInstantCheckResponse:
        """Run or serve cached passive security check for raw_hostname."""
        normalized_host = normalize_and_validate_hostname(raw_hostname)
        cache_key = f"{_CACHE_KEY_PREFIX}{normalized_host}"

        cached_response = await self._read_cache(cache_key)
        if cached_response is not None:
            return cached_response

        output = await self._checker.run(
            normalized_host,
            timeout_seconds=self._settings.public_scan_timeout_seconds,
        )

        response = PublicInstantCheckResponse(
            hostname=output.hostname,
            score=output.score,
            grade=output.grade,
            cached=False,
            checked_at=output.checked_at,
            duration_ms=output.duration_ms,
            tls=output.tls,
            checks=output.checks,
            cta_message=output.cta_message,
        )

        await self._write_cache(cache_key, response)

        ip_hash = public_scan_repo.hash_requester_ip(client_ip, self._settings.ip_hash_salt)
        expires_at = output.checked_at + timedelta(
            seconds=self._settings.public_scan_cache_ttl_seconds,
        )
        await public_scan_repo.save_public_instant_scan(
            self._session,
            normalized_hostname=output.hostname,
            requester_ip_hash=ip_hash,
            score=output.score,
            grade=output.grade,
            checks_json=[item.model_dump() for item in output.checks],
            duration_ms=output.duration_ms,
            expires_at=expires_at,
        )
        await self._session.commit()
        return response


def get_public_scan_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    redis_cache: Annotated[AsyncRedisCacheProtocol, Depends(get_redis_cache)],
    checker: Annotated[PassiveChecker, Depends(get_passive_checker)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> PublicScanService:
    """FastAPI dependency assembling PublicScanService (keeps api/v1 free of SQLAlchemy)."""
    return PublicScanService(
        session=session,
        redis_cache=redis_cache,
        checker=checker,
        settings=settings,
    )
