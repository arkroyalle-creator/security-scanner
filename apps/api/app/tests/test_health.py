"""Unit and edge-case tests for /healthz, /readyz, logging correlation, and config validation."""

import asyncio
import uuid

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn, ValidationError
from pydantic_settings import SettingsConfigDict
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.core.redis import AsyncRedisClient, get_redis
from app.db.session import AsyncDbPinger, get_db_pinger
from app.main import create_app


class HealthyRedisStub:
    """In-memory async Redis stub that responds to PING successfully."""

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class UnreachableRedisStub:
    """In-memory async Redis stub simulating a downed Redis instance."""

    async def ping(self) -> bool:
        raise RedisConnectionError("Error 111 connecting to redis:6379. Connection refused.")

    async def aclose(self) -> None:
        return None


class SlowRedisStub:
    """In-memory async Redis stub simulating a hung/tarpit Redis socket."""

    def __init__(self, delay_seconds: float) -> None:
        self._delay_seconds = delay_seconds

    async def ping(self) -> bool:
        await asyncio.sleep(self._delay_seconds)
        return True

    async def aclose(self) -> None:
        return None


class FalsePingRedisStub:
    """In-memory async Redis stub returning a falsy PING result."""

    async def ping(self) -> bool:
        return False

    async def aclose(self) -> None:
        return None


class HealthyDbStub:
    """In-memory async PostgreSQL pinger stub returning healthy."""

    async def ping(self, timeout_seconds: float) -> bool:
        return True


def _build_test_app(
    redis_stub: AsyncRedisClient,
    db_stub: AsyncDbPinger | None = None,
    *,
    ping_timeout_seconds: float = 1.0,
) -> FastAPI:
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn("postgresql+asyncpg://secscan:test@localhost:5432/secscan"),
        log_level="WARNING",
        redis_ping_timeout_seconds=ping_timeout_seconds,
        db_ping_timeout_seconds=ping_timeout_seconds,
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)
    app.dependency_overrides[get_redis] = lambda: redis_stub
    resolved_db_stub = db_stub if db_stub is not None else HealthyDbStub()
    app.dependency_overrides[get_db_pinger] = lambda: resolved_db_stub
    return app


async def test_healthz_returns_ok_and_echoes_valid_request_id() -> None:
    app = _build_test_app(HealthyRedisStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/healthz", headers={"X-Request-ID": "req-health-123"})

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Request-ID"] == "req-health-123"


async def test_healthz_replaces_unsafe_request_id_header() -> None:
    app = _build_test_app(HealthyRedisStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get(
            "/healthz",
            headers={"X-Request-ID": "bad id with spaces;inject"},
        )

    assert response.status_code == 200
    returned_id = response.headers["X-Request-ID"]
    assert returned_id != "bad id with spaces;inject"
    uuid.UUID(returned_id)


async def test_readyz_happy_path_when_redis_and_postgres_are_healthy() -> None:
    app = _build_test_app(HealthyRedisStub(), HealthyDbStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "redis": "ok", "postgres": "ok"}


async def test_readyz_returns_503_when_redis_is_unreachable() -> None:
    app = _build_test_app(UnreachableRedisStub(), HealthyDbStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "redis": "unreachable", "postgres": "ok"}


async def test_readyz_returns_503_when_redis_ping_times_out() -> None:
    app = _build_test_app(
        SlowRedisStub(delay_seconds=0.5),
        HealthyDbStub(),
        ping_timeout_seconds=0.05,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "redis": "unreachable", "postgres": "ok"}


async def test_readyz_returns_503_when_redis_ping_returns_false() -> None:
    app = _build_test_app(FalsePingRedisStub(), HealthyDbStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "redis": "unreachable", "postgres": "ok"}


async def test_not_found_returns_rfc7807_problem_detail() -> None:
    app = _build_test_app(HealthyRedisStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/does-not-exist", headers={"X-Request-ID": "req-404"})

    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json() == {
        "type": "about:blank",
        "title": "Not Found",
        "status": 404,
        "detail": "Not Found",
        "request_id": "req-404",
    }


def test_settings_fail_fast_when_redis_url_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secscan:pw@postgres:5432/secscan")
    with pytest.raises(ValidationError):
        IsolatedSettings()


def test_settings_fail_fast_when_redis_url_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("REDIS_URL", "http://not-a-redis-scheme:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secscan:pw@postgres:5432/secscan")
    with pytest.raises(ValidationError):
        IsolatedSettings()


def test_settings_fail_fast_when_database_url_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValidationError):
        IsolatedSettings()


def test_settings_fail_fast_when_database_url_uses_sync_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secscan:pw@postgres:5432/secscan")
    with pytest.raises(ValidationError):
        IsolatedSettings()


async def test_cors_preflight_allows_configured_origin_and_rejects_unknown_origin() -> None:
    app = _build_test_app(HealthyRedisStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        allowed = await client.options(
            "/api/v1/public/instant-check",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, Authorization, X-User-ID",
            },
        )
        rejected = await client.options(
            "/api/v1/public/instant-check",
            headers={
                "Origin": "https://evil.attacker.example",
                "Access-Control-Request-Method": "POST",
            },
        )

    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert allowed.headers.get("access-control-allow-credentials") == "true"

    assert rejected.status_code == 400
    assert "access-control-allow-origin" not in rejected.headers


def test_settings_fail_fast_when_cors_wildcard_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secscan:pw@postgres:5432/secscan")
    monkeypatch.setenv("SUPABASE_JWKS_URL", "https://auth.example.test/.well-known/jwks.json")
    monkeypatch.setenv("SUPABASE_JWT_ISSUER", "https://auth.example.test/auth/v1")
    monkeypatch.setenv("JWT_DEV_BYPASS", "false")
    monkeypatch.setenv("IP_HASH_SALT", "prod-unique-random-salt-0123456789")
    monkeypatch.setenv(
        "CHANNEL_ENCRYPTION_KEY",
        "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    monkeypatch.setenv("CORS_ORIGINS", "https://app.secscan.io,*")

    with pytest.raises(ValidationError, match="Wildcard"):
        IsolatedSettings()


async def test_unhandled_500_rfc7807_response_includes_cors_and_request_id_headers() -> None:
    app = _build_test_app(HealthyRedisStub())

    @app.get("/_test-unhandled-boom")
    async def _boom() -> dict[str, str]:
        raise RuntimeError("synthetic failure")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get(
            "/_test-unhandled-boom",
            headers={
                "Origin": "http://localhost:3000",
                "X-Request-ID": "req-500-cors-test",
            },
        )

    assert resp.status_code == 500
    assert resp.headers["content-type"].startswith("application/problem+json")
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert resp.headers.get("access-control-allow-credentials") == "true"
    assert resp.headers.get("x-request-id") == "req-500-cors-test"
    assert resp.json()["status"] == 500
    assert resp.json()["request_id"] == "req-500-cors-test"
