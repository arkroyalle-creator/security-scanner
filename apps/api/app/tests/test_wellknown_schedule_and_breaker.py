"""Tests for http_well_known verification, Domain Schedule PATCH API & Circuit Breaker."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import AuthContext, get_current_user_id
from app.core.circuit_breaker import QueueCircuitBreakerOpenError, assert_queue_capacity
from app.core.config import Settings, get_settings
from app.core.guardrails.http_verify import (
    WELL_KNOWN_MAX_BYTES,
    WELL_KNOWN_PATH,
    HttpxWellKnownVerifier,
)
from app.core.guardrails.ssrf import SSRFBlockedError
from app.core.metrics import PrometheusMetricsRegistry
from app.core.queue import get_scan_queue
from app.core.rate_limit import RateLimitResult, get_rate_limiter
from app.core.redis import get_redis, get_redis_cache
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import AuditLog, Domain, Organization, OrganizationMember
from app.schemas.public_scan import TLSInspectionResult
from app.services.api_key_service import ApiKeyService
from app.services.domain_service import get_host_resolver, get_well_known_verifier
from app.services.passive_checker import HTTPProbeResponse
from app.services.public_scan_service import get_http_probe, get_tls_inspector

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _ConfigurableQueueRedisStub:
    """In-memory Redis stub supporting ping + zset queue depth for circuit breaker tests."""

    def __init__(self, depths: dict[str, int] | None = None) -> None:
        self.depths: dict[str, int] = dict(depths or {})

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None

    async def type(self, key: str) -> str:
        return "zset" if key in self.depths else "none"

    async def zcard(self, key: str) -> int:
        return self.depths.get(key, 0)

    async def get(self, key: str) -> str | None:
        _ = key
        return None

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        _ = (key, value, ex)
        return True


class _AllowAllRateLimiter:
    async def enforce(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        _ = (scope, identifier, window_seconds)
        return RateLimitResult(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - 1),
            reset_after_seconds=60,
        )


class _RecordingQueue:
    def __init__(self) -> None:
        self.enqueued: list[str] = []

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, domain_id, queue_name)
        self.enqueued.append(str(scan_job_id))
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, queue_name)
        return f"purge:{purge_job_id}"


class _StubHostResolver:
    def __init__(self, ips_by_host: dict[str, list[str]] | None = None) -> None:
        self._ips_by_host = ips_by_host or {}

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips_by_host.get(hostname, ["93.184.216.34"]))


class _StubTLSInspector:
    async def inspect_tls(
        self,
        *,
        hostname: str,
        ip_address: str,
        port: int = 443,
        timeout_seconds: float = 2.5,
    ) -> TLSInspectionResult:
        _ = (hostname, ip_address, port, timeout_seconds)
        return TLSInspectionResult(
            tls_supported=True,
            protocol_version="TLSv1.3",
            days_until_expiry=80,
            is_expired=False,
            issuer_cn="Test CA",
            san_matches=True,
            error=None,
        )


class _StubHTTPProbe:
    async def probe(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> HTTPProbeResponse:
        _ = (hostname, ip_address, timeout_seconds)
        return HTTPProbeResponse(
            status_code=200,
            headers=(
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ("Content-Security-Policy", "default-src 'self'"),
                ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"),
            ),
            final_scheme="https",
            url=url,
        )


class _ChunkedByteStream(httpx.AsyncByteStream):
    """Streaming body helper recording exactly how many chunks were consumed."""

    def __init__(self, chunk: bytes, count: int) -> None:
        self._chunk = chunk
        self._count = count
        self.chunks_yielded = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            self.chunks_yielded += 1
            yield self._chunk

    async def aclose(self) -> None:
        return None


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _test_settings(
    *,
    max_queue_depth: int = 1000,
    retry_after: int = 60,
) -> Settings:
    base = get_settings()
    return Settings(
        env="development",
        app_name="SecScan-Test",
        log_level="WARNING",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
        max_queue_depth=max_queue_depth,
        circuit_breaker_retry_after_seconds=retry_after,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID | None = None,
    host_resolver: _StubHostResolver | None = None,
    well_known_verifier: HttpxWellKnownVerifier | None = None,
    redis_stub: _ConfigurableQueueRedisStub | None = None,
    scan_queue: _RecordingQueue | None = None,
    max_queue_depth: int = 1000,
    retry_after: int = 60,
) -> FastAPI:
    app = create_app(
        settings=_test_settings(max_queue_depth=max_queue_depth, retry_after=retry_after),
    )

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    active_redis = redis_stub if redis_stub is not None else _ConfigurableQueueRedisStub()
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: active_redis
    app.dependency_overrides[get_redis_cache] = lambda: active_redis
    app.dependency_overrides[get_rate_limiter] = lambda: _AllowAllRateLimiter()
    app.dependency_overrides[get_scan_queue] = lambda: (
        scan_queue if scan_queue is not None else _RecordingQueue()
    )
    app.dependency_overrides[get_host_resolver] = lambda: (
        host_resolver if host_resolver is not None else _StubHostResolver()
    )
    app.dependency_overrides[get_tls_inspector] = lambda: _StubTLSInspector()
    app.dependency_overrides[get_http_probe] = lambda: _StubHTTPProbe()

    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    if well_known_verifier is not None:
        app.dependency_overrides[get_well_known_verifier] = lambda: well_known_verifier
    return app


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plan_tier: str = "pro",
    roles: tuple[str, ...] = ("owner", "admin", "member", "viewer"),
    max_domains: int = 10,
) -> dict[str, uuid.UUID]:
    slug = f"b19-{uuid.uuid4().hex[:8]}"
    res: dict[str, uuid.UUID] = {}
    async with session_factory() as session:
        org = Organization(
            name=f"Org {slug}",
            slug=slug,
            plan_tier=plan_tier,
            max_domains=max_domains,
        )
        session.add(org)
        await session.flush()
        res["org_id"] = org.id
        for role in roles:
            uid = uuid.uuid4()
            session.add(OrganizationMember(organization_id=org.id, user_id=uid, role=role))
            res[role] = uid
        await session.commit()
    return res


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


# ---------------------------------------------------------------------------
# Workstream A: Cryptographic http_well_known Verification Tests
# ---------------------------------------------------------------------------


async def test_well_known_register_and_verify_exact_match_and_sni_str(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro")
    org_id = seed["org_id"]
    seen_sni: list[object] = []
    seen_hosts: list[str] = []
    token_holder: dict[str, str] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(request.extensions.get("sni_hostname"))
        seen_hosts.append(request.headers.get("host", ""))
        assert request.url.path == WELL_KNOWN_PATH
        assert request.url.host == "93.184.216.34"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain; charset=utf-8"},
            content=token_holder["token"].encode("utf-8"),
        )

    resolver = _StubHostResolver({"wk-exact.example.com": ["93.184.216.34"]})
    verifier = HttpxWellKnownVerifier(
        host_resolver=resolver,
        transport=httpx.MockTransport(_handler),
    )

    try:
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["admin"],
            host_resolver=resolver,
            well_known_verifier=verifier,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_create = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={
                    "hostname": "wk-exact.example.com",
                    "scan_cadence": "weekly",
                    "verification_method": "http_well_known",
                },
            )
            assert r_create.status_code == 201
            created = r_create.json()
            assert created["verification_method"] == "http_well_known"
            assert created["verification_instructions"] == {
                "method": "http_well_known",
                "url": "https://wk-exact.example.com/.well-known/secscan-verify.txt",
                "value": created["verification_token"],
            }
            token_holder["token"] = created["verification_token"]

            r_verify = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{created['id']}/verify",
            )

        assert r_verify.status_code == 200
        body = r_verify.json()
        assert body["verified"] is True
        assert body["method"] == "http_well_known"
        assert body["domain"]["is_verified"] is True
        assert body["domain"]["verification_expires_at"] is not None
        assert body["domain"]["verification_days_remaining"] in (89, 90)
        assert seen_sni == ["wk-exact.example.com"]
        assert isinstance(seen_sni[0], str)
        assert seen_hosts == ["wk-exact.example.com"]

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.verified",
                    )
                )
            ).scalars().all()
        assert len(logs) == 1
        assert logs[0].event_metadata["method"] == "http_well_known"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_well_known_verifier_multiline_and_trailing_newline_succeeds() -> None:
    expected = "secscan-verify=" + "a" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        body = f"# ownership verification\n\n  {expected}  \r\nother-line\n"
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=body.encode())

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"multi.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("multi.example.com", expected)
    assert res.verified is True
    assert res.reason is None


@pytest.mark.parametrize(
    "body_text",
    [
        "prefix-secscan-verify=" + "b" * 64 + "-suffix",
        "secscan-verify=" + "c" * 64,
        "",
    ],
)
async def test_well_known_verifier_rejects_partial_substring_and_wrong_token(
    body_text: str,
) -> None:
    expected = "secscan-verify=" + "b" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=body_text.encode("utf-8"),
        )

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"sub.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("sub.example.com", expected)
    assert res.verified is False
    assert res.reason == "token_mismatch"


async def test_well_known_verifier_rejects_html_content_type_even_with_token() -> None:
    expected = "secscan-verify=" + "d" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            content=f"<html><body>\n{expected}\n</body></html>".encode(),
        )

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"html.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("html.example.com", expected)
    assert res.verified is False
    assert res.reason == "html_content_type_rejected"


@pytest.mark.parametrize(
    "redirect_location",
    [
        "https://evil.example/.well-known/secscan-verify.txt",
        "http://169.254.169.254/latest/meta-data/",
        "https://redir.example.com/other-path",
    ],
)
async def test_well_known_verifier_rejects_cross_host_and_unsafe_redirects(
    redirect_location: str,
) -> None:
    expected = "secscan-verify=" + "e" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": redirect_location})

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"redir.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("redir.example.com", expected)
    assert res.verified is False
    assert res.reason == "redirect_not_allowed"


async def test_well_known_verifier_allows_single_same_host_http_to_https_upgrade() -> None:
    expected = "secscan-verify=" + "1" * 64
    calls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.scheme)
        if len(calls) == 1:
            # First HTTPS attempt fails (e.g. transient TLS error), triggering HTTP fallback.
            raise httpx.ConnectError("Initial HTTPS unavailable")
        if len(calls) == 2:
            assert request.url.scheme == "http"
            return httpx.Response(
                301,
                headers={"Location": "https://upgrade.example.com/.well-known/secscan-verify.txt"},
            )
        assert request.url.scheme == "https"
        assert request.extensions.get("sni_hostname") == "upgrade.example.com"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=expected.encode("utf-8"),
        )

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"upgrade.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("upgrade.example.com", expected)
    assert res.verified is True
    assert calls == ["https", "http", "https"]


@pytest.mark.parametrize("blocked_ip", ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"])
async def test_well_known_verifier_blocks_private_and_imds_ips(blocked_ip: str) -> None:
    expected = "secscan-verify=" + "2" * 64
    called = False

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, content=expected.encode("utf-8"))

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"imds.example.com": [blocked_ip]}),
        transport=httpx.MockTransport(_handler),
    )
    with pytest.raises(SSRFBlockedError):
        await verifier.verify_token("imds.example.com", expected)
    assert called is False


async def test_well_known_verifier_caps_oversized_body_at_4kib() -> None:
    expected = "secscan-verify=" + "3" * 64
    # 100 chunks of 1 KiB = 100 KiB; stream must stop right after 4 KiB.
    stream = _ChunkedByteStream(b"A" * 1024, 100)

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            stream=stream,
        )

    verifier = HttpxWellKnownVerifier(
        host_resolver=_StubHostResolver({"huge.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await verifier.verify_token("huge.example.com", expected)
    assert res.verified is False
    assert res.reason == "response_too_large"
    assert stream.chunks_yielded <= (WELL_KNOWN_MAX_BYTES // 1024) + 1


# ---------------------------------------------------------------------------
# Workstream B: Domain Schedule & Cadence API (PATCH /domains/{id}) Tests
# ---------------------------------------------------------------------------


async def test_patch_domain_schedule_recalculates_next_scan_at_and_audits(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="agency")
    org_id = seed["org_id"]
    now_utc = datetime.now(UTC)

    try:
        async with session_factory() as session:
            dom = Domain(
                organization_id=org_id,
                hostname="sched.example.com",
                verification_token="secscan-verify=" + "4" * 64,
                is_verified=True,
                verified_at=now_utc,
                verification_expires_at=now_utc + timedelta(days=90),
                scan_cadence="manual",
                preferred_scan_hour_utc=2,
                next_scan_at=None,
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # 1. Switch to daily @ 14:00 UTC -> future UTC datetime with hour == 14
            r_daily = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json={"scan_cadence": "daily", "preferred_scan_hour_utc": 14},
            )
            assert r_daily.status_code == 200
            daily_body = r_daily.json()
            assert daily_body["scan_cadence"] == "daily"
            assert daily_body["preferred_scan_hour_utc"] == 14
            next_daily = datetime.fromisoformat(daily_body["next_scan_at"])
            assert next_daily > now_utc
            assert next_daily.hour == 14 and next_daily.minute == 0

            # 2. Switch to weekly @ 6:00 UTC -> ~7 days ahead at 06:00 UTC
            r_weekly = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json={"scan_cadence": "weekly", "preferred_scan_hour_utc": 6},
            )
            assert r_weekly.status_code == 200
            next_weekly = datetime.fromisoformat(r_weekly.json()["next_scan_at"])
            assert next_weekly > now_utc + timedelta(days=5)
            assert next_weekly.hour == 6 and next_weekly.minute == 0

            # 3. Switch to manual -> next_scan_at becomes None
            r_manual = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json={"scan_cadence": "manual"},
            )
            assert r_manual.status_code == 200
            assert r_manual.json()["next_scan_at"] is None

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.updated",
                    )
                )
            ).scalars().all()
        assert len(logs) == 3
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize(
    ("plan_tier", "cadence", "expected_status"),
    [
        ("free", "manual", 200),
        ("free", "weekly", 403),
        ("free", "daily", 403),
        ("starter", "weekly", 200),
        ("starter", "daily", 403),
        ("pro", "weekly", 200),
        ("pro", "daily", 403),
        ("agency", "daily", 200),
    ],
)
async def test_patch_domain_plan_cadence_entitlement_matrix(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    plan_tier: str,
    cadence: str,
    expected_status: int,
) -> None:
    seed = await _seed_org(session_factory, plan_tier=plan_tier, roles=("owner",))
    org_id = seed["org_id"]
    try:
        async with session_factory() as session:
            dom = Domain(
                organization_id=org_id,
                hostname=f"tier-{plan_tier}.example.com",
                verification_token="secscan-verify=" + "5" * 64,
                is_verified=True,
                verified_at=datetime.now(UTC),
                verification_expires_at=datetime.now(UTC) + timedelta(days=90),
                scan_cadence="manual",
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json={"scan_cadence": cadence},
            )
        assert resp.status_code == expected_status
        if expected_status == 403:
            assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_patch_domain_switching_verification_method_resets_verified_state(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]
    now_utc = datetime.now(UTC)
    try:
        async with session_factory() as session:
            dom = Domain(
                organization_id=org_id,
                hostname="reset-method.example.com",
                verification_token="secscan-verify=" + "6" * 64,
                verification_method="dns_txt",
                is_verified=True,
                verified_at=now_utc,
                verification_expires_at=now_utc + timedelta(days=90),
                scan_cadence="weekly",
                next_scan_at=now_utc + timedelta(days=7),
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json={"verification_method": "http_well_known"},
            )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verification_method"] == "http_well_known"
        assert body["is_verified"] is False
        assert body["verified_at"] is None
        assert body["verification_expires_at"] is None
        assert body["verification_days_remaining"] is None
        assert body["next_scan_at"] is None
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},
        {"preferred_scan_hour_utc": -1},
        {"preferred_scan_hour_utc": 24},
    ],
)
async def test_patch_domain_invalid_payload_returns_rfc7807_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_payload: dict[str, Any],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]
    try:
        async with session_factory() as session:
            dom = Domain(
                organization_id=org_id,
                hostname="bad-patch.example.com",
                verification_token="secscan-verify=" + "7" * 64,
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
                json=bad_payload,
            )
        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_patch_domain_forbids_member_viewer_api_key_and_cross_tenant(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory, plan_tier="pro")
        seed_b = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
        org_a = seed_a["org_id"]
        org_b = seed_b["org_id"]
        org_ids.extend([org_a, org_b])

        async with session_factory() as session:
            dom = Domain(
                organization_id=org_a,
                hostname="rbac-patch.example.com",
                verification_token="secscan-verify=" + "8" * 64,
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        auth_owner = AuthContext(user_id=seed_a["owner"], organization_id=org_a, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            _k, api_key = await svc.create_api_key(
                auth_owner,
                name="Machine Key",
                scopes=["domains:read", "scans:trigger"],
                ip_address="127.0.0.1",
            )

        for role in ("member", "viewer"):
            app_low = _build_app(db_engine, session_factory, actor_user_id=seed_a[role])
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_low),
                base_url="http://testserver",
            ) as client:
                r = await client.patch(
                    f"/api/v1/orgs/{org_a}/domains/{domain_id}",
                    json={"preferred_scan_hour_utc": 5},
                )
            assert r.status_code == 403

        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://testserver",
        ) as client:
            r_key = await client.patch(
                f"/api/v1/orgs/{org_a}/domains/{domain_id}",
                json={"preferred_scan_hour_utc": 5},
                headers={"X-API-Key": api_key},
            )
        assert r_key.status_code in (401, 403)

        # Cross-tenant org_b owner referencing org_a domain under org_b path -> 404
        app_b = _build_app(db_engine, session_factory, actor_user_id=seed_b["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            r_cross_404 = await client.patch(
                f"/api/v1/orgs/{org_b}/domains/{domain_id}",
                json={"preferred_scan_hour_utc": 5},
            )
            r_cross_403 = await client.patch(
                f"/api/v1/orgs/{org_a}/domains/{domain_id}",
                json={"preferred_scan_hour_utc": 5},
            )
        assert r_cross_404.status_code == 404
        assert r_cross_403.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


# ---------------------------------------------------------------------------
# Workstream C: Global Queue-Flood Circuit Breaker (§7.3) Tests
# ---------------------------------------------------------------------------


async def test_circuit_breaker_unit_capacity_and_trip_counter() -> None:
    redis_ok = _ConfigurableQueueRedisStub({"queue:fast": 4})
    registry = PrometheusMetricsRegistry()
    depth = await assert_queue_capacity(
        redis_ok,
        queue_name="fast",
        max_depth=5,
        retry_after_seconds=45,
        metrics=registry,
    )
    assert depth == 4

    redis_full = _ConfigurableQueueRedisStub({"queue:fast": 5})
    with pytest.raises(QueueCircuitBreakerOpenError) as exc_info:
        await assert_queue_capacity(
            redis_full,
            queue_name="fast",
            max_depth=5,
            retry_after_seconds=45,
            metrics=registry,
        )
    assert exc_info.value.queue_name == "fast"
    assert exc_info.value.current_depth == 5
    assert exc_info.value.retry_after_seconds == 45

    prom = await registry.render_prometheus_text(redis_full)
    assert 'secscan_circuit_breaker_trips_total{queue="fast"} 1' in prom
    assert 'secscan_circuit_breaker_trips_total{queue="deep"} 0' in prom


async def test_circuit_breaker_trips_503_on_public_instant_check_and_metrics(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    redis_stub = _ConfigurableQueueRedisStub({"queue:fast": 10})
    app = _build_app(
        db_engine,
        session_factory,
        redis_stub=redis_stub,
        max_queue_depth=10,
        retry_after=60,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        r_503 = await client.post(
            "/api/v1/public/instant-check",
            json={"hostname": "breaker.example.com"},
        )
        assert r_503.status_code == 503
        assert r_503.headers["content-type"].startswith("application/problem+json")
        assert r_503.headers["retry-after"] == "60"
        problem = r_503.json()
        assert problem["type"] == "https://secscan.ai/problems/queue-overloaded"
        assert problem["title"] == "Service Temporarily Overloaded"
        assert problem["status"] == 503

        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200
        assert 'secscan_circuit_breaker_trips_total{queue="fast"} 1' in r_metrics.text


async def test_circuit_breaker_trips_503_on_scan_triggers_and_increments_deep_metric(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]
    now_utc = datetime.now(UTC)
    try:
        async with session_factory() as session:
            dom = Domain(
                organization_id=org_id,
                hostname="cb-deep.example.com",
                verification_token="secscan-verify=" + "9" * 64,
                is_verified=True,
                verified_at=now_utc,
                verification_expires_at=now_utc + timedelta(days=90),
            )
            session.add(dom)
            await session.commit()
            domain_id = dom.id

        redis_stub = _ConfigurableQueueRedisStub({"queue:deep": 5})
        queue_stub = _RecordingQueue()
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["owner"],
            redis_stub=redis_stub,
            scan_queue=queue_stub,
            max_queue_depth=5,
            retry_after=75,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r1 = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            r2 = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                json={},
            )
            assert r1.status_code == 503
            assert r1.headers["retry-after"] == "75"
            assert r1.json()["type"] == "https://secscan.ai/problems/queue-overloaded"
            assert r2.status_code == 503
            assert queue_stub.enqueued == []

            r_metrics = await client.get("/metrics")
            assert r_metrics.status_code == 200
            assert 'secscan_circuit_breaker_trips_total{queue="deep"} 2' in r_metrics.text

            # Drop depth below threshold -> trigger succeeds cleanly!
            redis_stub.depths["queue:deep"] = 4
            r_ok = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert r_ok.status_code == 202
            assert len(queue_stub.enqueued) == 1
    finally:
        await _cleanup_orgs(session_factory, [org_id])
