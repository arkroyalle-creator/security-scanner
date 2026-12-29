"""Integration and unit tests for the Passive 5-Second Public Security Checker & Rate Limiter."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from app.core.redis import get_redis, get_redis_cache, get_redis_eval
from app.db.repositories.public_scan_repo import hash_requester_ip
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import PublicInstantScan
from app.schemas.public_scan import TLSInspectionResult
from app.services.domain_service import get_host_resolver
from app.services.passive_checker import HTTPProbeResponse, HttpxHTTPProbe
from app.services.public_scan_service import get_http_probe, get_tls_inspector

_TEST_SALT = "test-suite-public-scan-salt-0123456789"


class _StubHostResolver:
    def __init__(self, ips_by_host: dict[str, list[str]]) -> None:
        self._ips_by_host = ips_by_host

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips_by_host.get(hostname, ["93.184.216.34"]))


class _StubTLSInspector:
    def __init__(
        self,
        result: TLSInspectionResult,
        *,
        delay_seconds: float = 0.0,
    ) -> None:
        self._result = result
        self._delay_seconds = delay_seconds

    async def inspect_tls(
        self,
        *,
        hostname: str,
        ip_address: str,
        port: int = 443,
        timeout_seconds: float = 2.5,
    ) -> TLSInspectionResult:
        if self._delay_seconds > 0:
            await asyncio.sleep(self._delay_seconds)
        return self._result


class _StubHTTPProbe:
    def __init__(
        self,
        responses_by_url: dict[str, HTTPProbeResponse],
        *,
        delay_seconds: float = 0.0,
    ) -> None:
        self._responses_by_url = responses_by_url
        self._delay_seconds = delay_seconds
        self.called_urls: list[str] = []

    async def probe(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> HTTPProbeResponse:
        self.called_urls.append(url)
        if self._delay_seconds > 0:
            await asyncio.sleep(self._delay_seconds)
        if url in self._responses_by_url:
            return self._responses_by_url[url]
        raise httpx.ConnectError(f"No stub configured for {url}")


class _BrokenRedisEval:
    async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        raise RedisConnectionError("Redis unavailable")


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


@pytest.fixture
async def live_redis() -> AsyncIterator[Redis]:
    settings = get_settings()
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        yield client
    finally:
        await client.aclose()


def _build_public_app(
    *,
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
    host_resolver: _StubHostResolver,
    tls_inspector: _StubTLSInspector,
    http_probe: _StubHTTPProbe,
    rate_limit_per_hour: int = 10,
    timeout_seconds: float = 5.0,
) -> FastAPI:
    live_settings = get_settings()
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn(str(live_settings.redis_url)),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        public_scan_rate_limit_per_hour=rate_limit_per_hour,
        public_scan_cache_ttl_seconds=600,
        public_scan_timeout_seconds=timeout_seconds,
        ip_hash_salt=_TEST_SALT,
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: redis_client
    app.dependency_overrides[get_redis_eval] = lambda: redis_client
    app.dependency_overrides[get_redis_cache] = lambda: redis_client
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_host_resolver] = lambda: host_resolver
    app.dependency_overrides[get_tls_inspector] = lambda: tls_inspector
    app.dependency_overrides[get_http_probe] = lambda: http_probe
    return app


def _hardened_tls() -> TLSInspectionResult:
    return TLSInspectionResult(
        tls_supported=True,
        protocol_version="TLSv1.3",
        days_until_expiry=75,
        is_expired=False,
        issuer_cn="Let's Encrypt R11",
        san_matches=True,
        error=None,
    )


def _hardened_headers() -> tuple[tuple[str, str], ...]:
    return (
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "geolocation=(), microphone=()"),
        ("Server", "cloudflare"),
        ("Set-Cookie", "sid=opaque; Secure; HttpOnly; SameSite=Lax"),
    )


async def _cleanup_public_artifacts(
    session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
    *,
    hostnames: list[str],
    ips: list[str],
) -> None:
    if hostnames:
        async with session_factory() as session:
            await session.execute(
                delete(PublicInstantScan).where(
                    PublicInstantScan.normalized_hostname.in_(hostnames),
                )
            )
            await session.commit()
    keys_to_delete = [f"public_scan:v1:{host}" for host in hostnames] + [
        f"ratelimit:public_instant_check:{ip}" for ip in ips
    ]
    if keys_to_delete:
        await redis_client.delete(*keys_to_delete)


async def test_hardened_https_site_scores_100_a_plus_and_hashes_ip_in_db(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"hardened-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=_hardened_headers(),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50000)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/api/v1/public/instant-check",
                json={"hostname": f"  {hostname.upper()}.  "},
            )

        assert resp.status_code == 200
        assert resp.headers["X-RateLimit-Limit"] == "10"
        assert resp.headers["X-RateLimit-Remaining"] == "9"
        assert int(resp.headers["X-RateLimit-Reset"]) >= 1

        body = resp.json()
        assert body["hostname"] == hostname
        assert body["score"] == 100
        assert body["grade"] == "A+"
        assert body["cached"] is False
        assert len(body["checks"]) == 8
        assert all(check["status"] == "pass" for check in body["checks"])

        expected_hash = hash_requester_ip(client_ip, _TEST_SALT)
        async with session_factory() as session:
            rows = (
                await session.execute(
                    select(PublicInstantScan).where(
                        PublicInstantScan.normalized_hostname == hostname,
                    )
                )
            ).scalars().all()
            assert len(rows) == 1
            assert rows[0].score == 100
            assert rows[0].grade == "A+"
            assert rows[0].requester_ip_hash == expected_hash
            assert client_ip not in rows[0].requester_ip_hash
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_weak_site_redacts_cookie_secret_and_penalizes_score(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"weak-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    leaked_cookie_val = "supersecret1234567890"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=(
                    ("X-Powered-By", "PHP/8.1.2"),
                    ("Server", "Apache/2.4.57"),
                    ("Set-Cookie", f"session={leaked_cookie_val}"),
                ),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50001)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] == 35  # 20 (https) + 15 (tls), all header/cookie checks failed
        assert body["grade"] == "F"
        assert leaked_cookie_val not in resp.text

        checks_by_id = {c["check_id"]: c for c in body["checks"]}
        assert checks_by_id["hsts"]["status"] == "fail"
        assert checks_by_id["csp"]["status"] == "fail"
        assert checks_by_id["x_content_type_options"]["status"] == "fail"
        assert checks_by_id["info_leakage_and_cookies"]["status"] == "fail"
        assert "PHP/8.1.2" in checks_by_id["info_leakage_and_cookies"]["detail"]
        assert "session" in checks_by_id["info_leakage_and_cookies"]["detail"]
        assert checks_by_id["hsts"]["recommendation"]

        async with session_factory() as session:
            row = (
                await session.execute(
                    select(PublicInstantScan).where(
                        PublicInstantScan.normalized_hostname == hostname,
                    )
                )
            ).scalar_one()
            assert leaked_cookie_val not in str(row.checks_json)
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_expired_tls_certificate_fails_tls_health_and_penalizes_score(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"expired-tls-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    expired_tls = TLSInspectionResult(
        tls_supported=True,
        protocol_version="TLSv1.3",
        days_until_expiry=-3,
        is_expired=True,
        issuer_cn="Test CA",
        san_matches=True,
        error="certificate has expired",
    )
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=_hardened_headers(),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(expired_tls),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50002)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 200
        body = resp.json()
        assert body["score"] == 85
        assert body["grade"] == "A"
        checks_by_id = {c["check_id"]: c for c in body["checks"]}
        assert checks_by_id["tls_health"]["status"] == "fail"
        assert checks_by_id["tls_health"]["earned"] == 0
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


@pytest.mark.parametrize("private_ip", ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"])
async def test_ssrf_on_initial_hostname_blocked_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    private_ip: str,
) -> None:
    hostname = f"ssrf-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe({})
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: [private_ip]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50003)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert resp.json()["type"] == "urn:secscan:error:ssrf-blocked"
        assert probe.called_urls == []
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


@pytest.mark.parametrize(
    "redirect_location",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/healthz",
        "https://rebind-internal.example.com/secret",
    ],
)
async def test_ssrf_via_http_302_redirect_blocked_before_connecting(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    redirect_location: str,
) -> None:
    hostname = f"redir-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=302,
                headers=(("Location", redirect_location),),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver(
            {
                hostname: ["93.184.216.34"],
                "rebind-internal.example.com": ["10.0.0.5"],
            }
        ),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50004)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert resp.json()["type"] == "urn:secscan:error:ssrf-blocked"
        # Probe MUST NOT have connected to the malicious redirect target.
        assert probe.called_urls == [f"https://{hostname}/"]
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


@pytest.mark.parametrize("bad_host", ["localhost", "evil.com;rm -rf /", "127.0.0.1"])
async def test_invalid_hostname_returns_422_rfc7807(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    bad_host: str,
) -> None:
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=_StubHTTPProbe({}),
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50005)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": bad_host})

        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert resp.json()["type"] == "urn:secscan:error:invalid-hostname"
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[],
            ips=[client_ip],
        )


async def test_second_request_serves_redis_cache_without_reprobing_or_reinserting(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"cached-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=_hardened_headers(),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50006)),
            base_url="http://testserver",
        ) as client:
            first = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})
            second = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert first.status_code == 200
        assert second.status_code == 200
        assert first.json()["cached"] is False
        assert second.json()["cached"] is True
        assert second.json()["score"] == first.json()["score"]
        assert len(probe.called_urls) == 1

        async with session_factory() as session:
            rows = (
                await session.execute(
                    select(PublicInstantScan).where(
                        PublicInstantScan.normalized_hostname == hostname,
                    )
                )
            ).scalars().all()
            assert len(rows) == 1
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_rate_limiter_enforces_429_headers_and_isolates_distinct_client_ips(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"ratelimit-{uuid.uuid4().hex[:8]}.example.com"
    ip_a = f"198.51.100.{uuid.uuid4().int % 100 + 1}"
    ip_b = f"198.51.100.{uuid.uuid4().int % 100 + 120}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=_hardened_headers(),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
        rate_limit_per_hour=2,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(ip_a, 50010)),
            base_url="http://testserver",
        ) as client_a:
            r1 = await client_a.post("/api/v1/public/instant-check", json={"hostname": hostname})
            r2 = await client_a.post("/api/v1/public/instant-check", json={"hostname": hostname})
            r3 = await client_a.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert r1.status_code == 200
        assert r1.headers["X-RateLimit-Remaining"] == "1"
        assert r2.status_code == 200
        assert r2.headers["X-RateLimit-Remaining"] == "0"

        assert r3.status_code == 429
        assert r3.headers["content-type"].startswith("application/problem+json")
        assert r3.json()["type"] == "urn:secscan:error:rate-limit-exceeded"
        assert int(r3.headers["Retry-After"]) >= 1
        assert r3.headers["X-RateLimit-Limit"] == "2"
        assert r3.headers["X-RateLimit-Remaining"] == "0"
        assert int(r3.headers["X-RateLimit-Reset"]) >= 1

        # Distinct IP is unaffected by IP A's exhaustion.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(ip_b, 50011)),
            base_url="http://testserver",
        ) as client_b:
            rb = await client_b.post("/api/v1/public/instant-check", json={"hostname": hostname})
        assert rb.status_code == 200
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[ip_a, ip_b],
        )


async def test_rate_limiter_fails_closed_with_503_when_redis_unavailable(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"redis-down-{uuid.uuid4().hex[:8]}.example.com"
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=_StubHTTPProbe({}),
    )
    app.dependency_overrides[get_rate_limiter] = lambda: SlidingWindowRateLimiter(
        _BrokenRedisEval(),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("203.0.113.99", 50012)),
        base_url="http://testserver",
    ) as client:
        resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

    assert resp.status_code == 503
    assert resp.headers["content-type"].startswith("application/problem+json")
    assert resp.json()["type"] == "urn:secscan:error:service-unavailable"


async def test_passive_check_timeout_returns_504_rfc7807(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"slow-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=_hardened_headers(),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        },
        delay_seconds=0.5,
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls(), delay_seconds=0.5),
        http_probe=probe,
        timeout_seconds=0.05,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50013)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 504
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert resp.json()["type"] == "urn:secscan:error:passive-check-timeout"
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_warn_checks_partial_credit_and_csp_frame_ancestors(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"warn-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    expiring_soon_tls = TLSInspectionResult(
        tls_supported=True,
        protocol_version="TLSv1.2",
        days_until_expiry=7,
        is_expired=False,
        issuer_cn="Test CA",
        san_matches=True,
        error=None,
    )
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=(
                    ("Strict-Transport-Security", "max-age=86400"),
                    (
                        "Content-Security-Policy",
                        "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'",
                    ),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Server", "nginx/1.25.0"),
                ),
                final_scheme="https",
                url=f"https://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(expiring_soon_tls),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50014)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 200
        body = resp.json()
        checks_by_id = {c["check_id"]: c for c in body["checks"]}
        assert checks_by_id["tls_health"]["status"] == "warn"
        assert checks_by_id["hsts"]["status"] == "warn"
        assert checks_by_id["csp"]["status"] == "warn"
        assert checks_by_id["clickjacking_protection"]["status"] == "pass"
        assert checks_by_id["info_leakage_and_cookies"]["status"] == "warn"
        assert body["score"] == 20 + 8 + 8 + 8 + 10 + 10 + 5 + 5  # 74 -> C
        assert body["grade"] == "C"
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_safe_redirect_chain_and_max_3_hop_cap(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"hop-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    probe = _StubHTTPProbe(
        {
            f"https://{hostname}/": HTTPProbeResponse(
                status_code=301,
                headers=(("Location", f"https://{hostname}/step1"),),
                final_scheme="https",
                url=f"https://{hostname}/",
            ),
            f"https://{hostname}/step1": HTTPProbeResponse(
                status_code=302,
                headers=(("Location", f"https://{hostname}/step2"),),
                final_scheme="https",
                url=f"https://{hostname}/step1",
            ),
            f"https://{hostname}/step2": HTTPProbeResponse(
                status_code=307,
                headers=(("Location", f"https://{hostname}/step3"),),
                final_scheme="https",
                url=f"https://{hostname}/step2",
            ),
            f"https://{hostname}/step3": HTTPProbeResponse(
                status_code=302,
                headers=(("Location", f"https://{hostname}/step4"),),
                final_scheme="https",
                url=f"https://{hostname}/step3",
            ),
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(_hardened_tls()),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50015)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 200
        # Initial request + max 3 redirects = 4 probes total; step4 never fetched.
        assert len(probe.called_urls) == 4
        assert f"https://{hostname}/step4" not in probe.called_urls
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_plain_http_only_site_fails_https_enforced_and_tls_health(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    hostname = f"http-only-{uuid.uuid4().hex[:8]}.example.com"
    client_ip = f"203.0.113.{uuid.uuid4().int % 200 + 1}"
    # HTTPS probe not stubbed (simulates connection refused on 443), HTTP returns 200.
    probe = _StubHTTPProbe(
        {
            f"http://{hostname}/": HTTPProbeResponse(
                status_code=200,
                headers=(("X-Content-Type-Options", "nosniff"),),
                final_scheme="http",
                url=f"http://{hostname}/",
            )
        }
    )
    app = _build_public_app(
        db_engine=db_engine,
        session_factory=session_factory,
        redis_client=live_redis,
        host_resolver=_StubHostResolver({hostname: ["93.184.216.34"]}),
        tls_inspector=_StubTLSInspector(
            TLSInspectionResult(tls_supported=False, error="Connection refused"),
        ),
        http_probe=probe,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(client_ip, 50016)),
            base_url="http://testserver",
        ) as client:
            resp = await client.post("/api/v1/public/instant-check", json={"hostname": hostname})

        assert resp.status_code == 200
        body = resp.json()
        checks_by_id = {c["check_id"]: c for c in body["checks"]}
        assert checks_by_id["https_enforced"]["status"] == "fail"
        assert checks_by_id["tls_health"]["status"] == "fail"
        assert checks_by_id["x_content_type_options"]["status"] == "pass"
        assert body["grade"] == "F"
    finally:
        await _cleanup_public_artifacts(
            session_factory,
            live_redis,
            hostnames=[hostname],
            ips=[client_ip],
        )


async def test_httpx_http_probe_passes_sni_hostname_as_str_never_bytes() -> None:
    captured_requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, headers={"Strict-Transport-Security": "max-age=31536000"})

    probe = HttpxHTTPProbe(transport=httpx.MockTransport(_handler))

    https_resp = await probe.probe(
        url="https://example.com/",
        hostname="example.com",
        ip_address="93.184.216.34",
        timeout_seconds=3.0,
    )
    http_resp = await probe.probe(
        url="http://example.com/",
        hostname="example.com",
        ip_address="93.184.216.34",
        timeout_seconds=3.0,
    )

    assert https_resp.status_code == 200
    assert http_resp.status_code == 200
    assert len(captured_requests) == 2

    https_sni = captured_requests[0].extensions.get("sni_hostname")
    assert isinstance(https_sni, str)
    assert not isinstance(https_sni, bytes)
    assert https_sni == "example.com"
    assert captured_requests[0].headers["host"] == "example.com"
    assert "sni_hostname" not in captured_requests[1].extensions


@pytest.mark.parametrize(
    ("cookie_header", "expected_status", "expected_fragment"),
    [
        ("theme=dark; Secure; SameSite=Lax", "pass", "No verbose server version banners"),
        ("lang=ckb; Secure", "pass", "No verbose server version banners"),
        ("session_id=opaque; Secure", "warn", "missing HttpOnly"),
        ("theme=dark; SameSite=Lax", "warn", "missing Secure"),
    ],
)
async def test_smart_cookie_classification_distinguishes_ui_and_session_cookies(
    cookie_header: str,
    expected_status: str,
    expected_fragment: str,
) -> None:
    from app.services.passive_checker import _evaluate_checks

    resp = HTTPProbeResponse(
        status_code=200,
        headers=(
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Set-Cookie", cookie_header),
        ),
        final_scheme="https",
        url="https://app.example.com/",
    )
    checks = {
        c.check_id: c
        for c in _evaluate_checks(http_response=resp, tls_result=_hardened_tls())
    }
    cookie_check = checks["info_leakage_and_cookies"]
    assert cookie_check.status == expected_status
    assert expected_fragment in cookie_check.detail


@pytest.mark.parametrize(
    ("status_code", "waf_headers"),
    [
        (403, (("cf-mitigated", "challenge"), ("Server", "cloudflare"))),
        (503, (("Server", "AkamaiGHost"),)),
    ],
)
async def test_waf_bot_challenge_emits_warning_instead_of_hard_failure(
    status_code: int,
    waf_headers: tuple[tuple[str, str], ...],
) -> None:
    from app.services.passive_checker import _evaluate_checks

    resp = HTTPProbeResponse(
        status_code=status_code,
        headers=waf_headers,
        final_scheme="https",
        url="https://protected.example.com/",
    )
    checks = {
        c.check_id: c
        for c in _evaluate_checks(http_response=resp, tls_result=_hardened_tls())
    }
    assert checks["https_enforced"].status == "warn"
    assert "WAF bot-challenge" in checks["https_enforced"].detail
    assert checks["hsts"].status == "warn"
    assert "header checks may be incomplete" in checks["hsts"].detail
    assert checks["csp"].status == "warn"
    assert checks["x_content_type_options"].status == "warn"
    assert checks["clickjacking_protection"].status == "warn"
