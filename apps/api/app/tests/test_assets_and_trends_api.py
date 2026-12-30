"""Unit, integration, RBAC, and RLS tests for Asset Inventory & Score Trend APIs (Build #13)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.redis import get_redis
from app.db.repositories import asset_repo, trend_repo
from app.db.repositories.asset_repo import _escape_like_pattern
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    Asset,
    Domain,
    Finding,
    Organization,
    OrganizationMember,
    ScanJob,
)
from app.services.asset_service import compute_tls_days_remaining, extract_asset_hostname

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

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
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID | None,
) -> FastAPI:
    live_settings = get_settings()
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key=_TEST_AES_KEY,
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_and_domain(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    hostname_prefix: str = "easm",
) -> dict[str, uuid.UUID | str]:
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    now = datetime.now(UTC)
    host = f"{hostname_prefix}-{uuid.uuid4().hex[:8]}.example.com"

    async with session_factory() as session:
        org = Organization(
            name=f"EASM Org {uuid.uuid4().hex[:6]}",
            slug=f"easm-{uuid.uuid4().hex[:10]}",
        )
        session.add(org)
        await session.flush()

        session.add_all([
            OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
            OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
        ])

        domain = Domain(
            organization_id=org.id,
            hostname=host,
            verification_token=f"secscan-verify={'c' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
            "hostname": host,
        }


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
# 1. Pure Unit Helpers
# ---------------------------------------------------------------------------


def test_unit_compute_tls_days_remaining_and_extract_asset_hostname() -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    assert compute_tls_days_remaining(None, now_utc=now) is None
    assert compute_tls_days_remaining(now + timedelta(days=45, hours=3), now_utc=now) == 45
    assert compute_tls_days_remaining(now + timedelta(days=10, hours=1), now_utc=now) == 10
    assert compute_tls_days_remaining(now - timedelta(days=3, hours=1), now_utc=now) == -4
    assert compute_tls_days_remaining(datetime(2026, 6, 15, 12, 0, 0), now_utc=now) == 14

    assert extract_asset_hostname("https://API.Example.COM:443/v1") == "api.example.com"
    assert extract_asset_hostname("sub.Example.COM") == "sub.example.com"


def test_unit_escape_like_pattern_handles_backslash_percent_underscore() -> None:
    assert _escape_like_pattern(r"100%_test\path") == r"100\%\_test\\path"


# ---------------------------------------------------------------------------
# 2. Attack Surface Asset Inventory API Tests
# ---------------------------------------------------------------------------


async def test_assets_happy_path_summary_and_tls_days_remaining(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    now = datetime.now(UTC)
    try:
        async with session_factory() as session:
            session.add_all([
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://app.example.com",
                    ip_addresses=["93.184.216.34"],
                    ports=[443],
                    tech_stack=["nginx", "nextjs"],
                    http_status=200,
                    page_title="App Portal",
                    tls_issuer="Let's Encrypt R3",
                    tls_expires_at=now + timedelta(days=60, hours=6),
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://expiring.example.com",
                    ip_addresses=["93.184.216.35"],
                    ports=[443],
                    tech_stack=["cloudflare", "nginx"],
                    http_status=200,
                    page_title="Expiring Edge",
                    tls_issuer="DigiCert",
                    tls_expires_at=now + timedelta(days=12, hours=6),
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://expired.example.com",
                    ip_addresses=["93.184.216.36"],
                    ports=[443],
                    tech_stack=["apache"],
                    http_status=503,
                    page_title="Legacy Service",
                    tls_issuer="Old CA",
                    tls_expires_at=now - timedelta(days=5, hours=6),
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="subdomain",
                    value="old.example.com",
                    ip_addresses=[],
                    ports=[],
                    tech_stack=["php"],
                    http_status=None,
                    page_title=None,
                    tls_issuer=None,
                    tls_expires_at=None,
                    is_active=False,
                ),
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets")

        assert resp.status_code == 200
        body = resp.json()
        assert body["domain_id"] == str(domain_id)
        assert body["hostname"] == seed["hostname"]
        assert body["summary"] == {
            "total_assets": 4,
            "active_assets": 3,
            "expiring_tls_soon": 2,  # expiring (+12d) + expired (-5d), both active & <= now+30d
            "unique_technologies": ["apache", "cloudflare", "nextjs", "nginx", "php"],
        }
        assert body["next_cursor"] is None

        by_host = {item["hostname"]: item for item in body["items"]}
        assert by_host["app.example.com"]["tls_days_remaining"] == 60
        assert by_host["app.example.com"]["http_status"] == 200
        assert by_host["app.example.com"]["page_title"] == "App Portal"
        assert by_host["expiring.example.com"]["tls_days_remaining"] == 12
        assert by_host["expired.example.com"]["tls_days_remaining"] < 0
        assert by_host["old.example.com"]["tls_days_remaining"] is None
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_tech_and_is_active_filters(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add_all([
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://web1.example.com",
                    tech_stack=["nginx", "fastapi"],
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://web2.example.com",
                    tech_stack=["apache"],
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="subdomain",
                    value="stale.example.com",
                    tech_stack=["nginx"],
                    is_active=False,
                ),
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            tech_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets?tech=NGINX"
            )
            active_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets?is_active=true"
            )
            inactive_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets?is_active=false"
            )
            combined_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets?tech=nginx&is_active=true"
            )

        assert tech_resp.status_code == 200
        assert {i["hostname"] for i in tech_resp.json()["items"]} == {
            "web1.example.com",
            "stale.example.com",
        }
        assert {i["hostname"] for i in active_resp.json()["items"]} == {
            "web1.example.com",
            "web2.example.com",
        }
        assert {i["hostname"] for i in inactive_resp.json()["items"]} == {"stale.example.com"}
        assert {i["hostname"] for i in combined_resp.json()["items"]} == {"web1.example.com"}
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_q_search_case_insensitive_and_escapes_wildcards(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add_all([
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="subdomain",
                    value="api-prod.example.com",
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="api_endpoint",
                    value="https://api.example.com/100%_test/health",
                    is_active=True,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="api_endpoint",
                    value="https://api.example.com/100XYtest/health",
                    is_active=True,
                ),
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            ci_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                params={"q": "API-PROD"},
            )
            wildcard_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                params={"q": "100%_test"},
            )

        assert ci_resp.status_code == 200
        assert [i["value"] for i in ci_resp.json()["items"]] == ["api-prod.example.com"]

        # Literal % and _ MUST NOT match "100XYtest" or "api-prod"!
        assert wildcard_resp.status_code == 200
        assert [i["value"] for i in wildcard_resp.json()["items"]] == [
            "https://api.example.com/100%_test/health"
        ]
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_cursor_pagination_traverses_all_rows_without_duplicates(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add_all([
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="subdomain",
                    value=f"host-{i}.example.com",
                    is_active=True,
                )
                for i in range(5)
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        seen_ids: list[str] = []
        cursor: str | None = None
        pages = 0

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            while True:
                params: dict[str, str | int] = {"limit": 2}
                if cursor is not None:
                    params["cursor"] = cursor
                resp = await client.get(
                    f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                    params=params,
                )
                assert resp.status_code == 200
                body = resp.json()
                pages += 1
                seen_ids.extend(item["id"] for item in body["items"])
                cursor = body["next_cursor"]
                if cursor is None:
                    break

        assert pages == 3
        assert len(seen_ids) == 5
        assert len(set(seen_ids)) == 5
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("bad_limit", [0, 101])
async def test_assets_invalid_limit_returns_rfc7807_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_limit: int,
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                params={"limit": bad_limit},
            )
        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 3. Score Trend & Diff Analytics API Tests
# ---------------------------------------------------------------------------


async def test_trends_chronological_order_deltas_diffs_and_open_severity_breakdown(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    try:
        async with session_factory() as session:
            s1 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="completed",
                score=70,
                findings_summary={
                    "new_findings": 4,
                    "fixed_findings": 0,
                    "persisting_findings": 0,
                    "reopened_findings": 0,
                },
                completed_at=t0,
            )
            s_failed = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="scheduled",
                status="failed",
                score=None,
                findings_summary={},
                completed_at=t0 + timedelta(days=1),
            )
            s_queued = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="queued",
                score=None,
                findings_summary={},
            )
            s2 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="scheduled",
                status="completed",
                score=82,
                findings_summary={
                    "new_findings": 0,
                    "fixed_findings": 2,
                    "persisting_findings": 2,
                    "reopened_findings": 0,
                },
                completed_at=t0 + timedelta(days=7),
            )
            s3 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="ci_webhook",
                status="completed",
                score=78,
                findings_summary={
                    "detected": 1,
                    "resolved": 0,
                    "persisting": 2,
                    "reopened": 1,
                },
                completed_at=t0 + timedelta(days=14),
            )
            session.add_all([s1, s_failed, s_queued, s2, s3])
            await session.flush()

            # Seed open findings AND non-open findings (which MUST be excluded from breakdown!).
            session.add_all([
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="api_security",
                    title="Open Critical",
                    severity="critical",
                    status="open",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="passive_http_hygiene",
                    title="Open High 1",
                    severity="high",
                    status="open",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="passive_http_hygiene",
                    title="Open High 2",
                    severity="high",
                    status="open",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="email_security",
                    title="Fixed High (excluded)",
                    severity="high",
                    status="fixed",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="email_security",
                    title="False Positive Medium (excluded)",
                    severity="medium",
                    status="false_positive",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="email_security",
                    title="Accepted Risk Low (excluded)",
                    severity="low",
                    status="accepted_risk",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="email_security",
                    title="Open Info",
                    severity="info",
                    status="open",
                ),
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends")

        assert resp.status_code == 200
        body = resp.json()
        assert body["domain_id"] == str(domain_id)
        assert body["hostname"] == seed["hostname"]
        assert body["current_score"] == 78
        assert body["latest_delta"] == -4
        assert body["total_completed_scans"] == 3
        assert body["open_severity_breakdown"] == {
            "critical": 1,
            "high": 2,
            "medium": 0,
            "low": 0,
            "info": 1,
        }

        pts = body["points"]
        assert len(pts) == 3
        assert [p["security_score"] for p in pts] == [70, 82, 78]
        assert [p["score_delta"] for p in pts] == [0, 12, -4]
        assert pts[0]["new_findings"] == 4
        assert pts[1]["fixed_findings"] == 2
        assert pts[1]["persisting_findings"] == 2
        assert pts[2]["new_findings"] == 1
        assert pts[2]["reopened_findings"] == 1
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_trends_zero_completed_scans_returns_empty_points_and_null_scores(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends")

        assert resp.status_code == 200
        body = resp.json()
        assert body["current_score"] is None
        assert body["latest_delta"] is None
        assert body["total_completed_scans"] == 0
        assert body["points"] == []
        assert body["open_severity_breakdown"] == {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_trends_limit_returns_latest_in_chronological_order_with_true_total(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    t0 = datetime(2026, 4, 1, 0, 0, 0, tzinfo=UTC)
    try:
        async with session_factory() as session:
            scores = [60, 72, 85, 91]
            for idx, sc in enumerate(scores):
                session.add(
                    ScanJob(
                        organization_id=org_id,
                        domain_id=domain_id,
                        trigger_type="scheduled",
                        status="completed",
                        score=sc,
                        findings_summary={},
                        completed_at=t0 + timedelta(days=idx * 7),
                    )
                )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends",
                params={"limit": 2},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["total_completed_scans"] == 4
        assert body["current_score"] == 91
        assert body["latest_delta"] == 6
        assert [p["security_score"] for p in body["points"]] == [85, 91]
        # First point in window (85) has exact delta relative to preceding scan (72) -> +13!
        assert [p["score_delta"] for p in body["points"]] == [13, 6]
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("bad_limit", [0, 100])
async def test_trends_invalid_limit_returns_rfc7807_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_limit: int,
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends",
                params={"limit": bad_limit},
            )
        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 4. Multi-Tenant Isolation (INV-02), RBAC, Auth & RLS Fail-Closed Tests
# ---------------------------------------------------------------------------


async def test_cross_tenant_and_missing_domain_isolation_on_assets_and_trends(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_and_domain(session_factory, hostname_prefix="tenant-a")
        seed_b = await _seed_org_and_domain(session_factory, hostname_prefix="tenant-b")
        org_a = seed_a["org_id"]
        dom_a = seed_a["domain_id"]
        org_b = seed_b["org_id"]
        viewer_b = seed_b["viewer_id"]
        assert isinstance(org_a, uuid.UUID)
        assert isinstance(dom_a, uuid.UUID)
        assert isinstance(org_b, uuid.UUID)
        assert isinstance(viewer_b, uuid.UUID)
        org_ids.extend([org_a, org_b])

        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            # Org B querying Org A's domain_id under Org B's org_id -> RFC 7807 404.
            for suffix in ("assets", "trends"):
                r_404 = await client_b.get(f"/api/v1/orgs/{org_b}/domains/{dom_a}/{suffix}")
                assert r_404.status_code == 404
                assert r_404.headers["content-type"].startswith("application/problem+json")

                # Org B targeting Org A's org_id directly -> RFC 7807 403.
                r_403 = await client_b.get(f"/api/v1/orgs/{org_a}/domains/{dom_a}/{suffix}")
                assert r_403.status_code == 403
                assert r_403.headers["content-type"].startswith("application/problem+json")

                # Random non-existent domain_id -> RFC 7807 404.
                r_missing = await client_b.get(
                    f"/api/v1/orgs/{org_b}/domains/{uuid.uuid4()}/{suffix}"
                )
                assert r_missing.status_code == 404
                assert r_missing.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_unauthenticated_caller_gets_401_rfc7807_on_assets_and_trends(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            for suffix in ("assets", "trends"):
                resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/{suffix}")
                assert resp.status_code == 401
                assert resp.headers["content-type"].startswith("application/problem+json")
                assert resp.headers.get("www-authenticate") == "Bearer"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_direct_asset_and_trend_repos_fail_closed_without_rls_guc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add(
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://rls-asset.example.com",
                    tech_stack=["nginx"],
                    is_active=True,
                )
            )
            session.add(
                ScanJob(
                    organization_id=org_id,
                    domain_id=domain_id,
                    trigger_type="manual",
                    status="completed",
                    score=92,
                    findings_summary={},
                    completed_at=datetime.now(UTC),
                )
            )
            session.add(
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
                    plugin_id="passive_http_hygiene",
                    title="RLS Open Finding",
                    severity="high",
                    status="open",
                )
            )
            await session.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_easm_role') "
                    "THEN CREATE ROLE app_rls_easm_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_easm_role"))
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_easm_role"
                )
            )
            await session.commit()

        # 1. WITHOUT SET LOCAL app.current_org_id -> MUST return 0 rows / 0 counts (fail-closed!).
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_easm_role"))
            assets_no_ctx, _ = await asset_repo.list_domain_assets(rls_sess, org_id, domain_id)
            total_no_ctx, _, _, _ = await asset_repo.get_domain_asset_summary(
                rls_sess,
                org_id,
                domain_id,
            )
            jobs_no_ctx, _, count_no_ctx = await trend_repo.list_domain_score_trends(
                rls_sess,
                org_id,
                domain_id,
            )
            sev_no_ctx = await trend_repo.get_open_severity_breakdown(rls_sess, org_id, domain_id)

            assert assets_no_ctx == []
            assert total_no_ctx == 0
            assert jobs_no_ctx == []
            assert count_no_ctx == 0
            assert sev_no_ctx["high"] == 0

        # 2. WITH matching SET LOCAL app.current_org_id -> returns exact tenant rows.
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_easm_role"))
            await set_tenant_rls_context(rls_sess, org_id)
            assets_ok, _ = await asset_repo.list_domain_assets(rls_sess, org_id, domain_id)
            jobs_ok, _, count_ok = await trend_repo.list_domain_score_trends(
                rls_sess,
                org_id,
                domain_id,
            )
            sev_ok = await trend_repo.get_open_severity_breakdown(rls_sess, org_id, domain_id)

            assert len(assets_ok) == 1
            assert len(jobs_ok) == 1
            assert count_ok == 1
            assert sev_ok["high"] == 1
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_empty_domain_returns_zero_summary_and_empty_items(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets")

        assert resp.status_code == 200
        body = resp.json()
        assert body["items"] == []
        assert body["next_cursor"] is None
        assert body["summary"] == {
            "total_assets": 0,
            "active_assets": 0,
            "expiring_tls_soon": 0,
            "unique_technologies": [],
        }
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_summary_ignores_inactive_expiring_tls_and_deduplicates_tech(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    now = datetime.now(UTC)
    try:
        async with session_factory() as session:
            session.add_all([
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://inactive-soon.example.com",
                    tech_stack=["nginx", "react"],
                    tls_expires_at=now + timedelta(days=5),
                    is_active=False,
                ),
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="http_service",
                    value="https://active-healthy.example.com",
                    tech_stack=["nginx", "cloudflare"],
                    tls_expires_at=now + timedelta(days=90),
                    is_active=True,
                ),
            ])
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets")

        assert resp.status_code == 200
        summary = resp.json()["summary"]
        assert summary["total_assets"] == 2
        assert summary["active_assets"] == 1
        assert summary["expiring_tls_soon"] == 0
        assert summary["unique_technologies"] == ["cloudflare", "nginx", "react"]
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_trends_single_completed_scan_has_zero_delta(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    viewer_id = seed["viewer_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add(
                ScanJob(
                    organization_id=org_id,
                    domain_id=domain_id,
                    trigger_type="manual",
                    status="completed",
                    score=88,
                    findings_summary={"new_findings": 3},
                    completed_at=datetime.now(UTC),
                )
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends")

        assert resp.status_code == 200
        body = resp.json()
        assert body["total_completed_scans"] == 1
        assert body["current_score"] == 88
        assert body["latest_delta"] == 0
        assert len(body["points"]) == 1
        assert body["points"][0]["score_delta"] == 0
        assert body["points"][0]["new_findings"] == 3
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_assets_and_trends_allow_all_org_roles_from_viewer_up(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_domain(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    role_users: dict[str, uuid.UUID] = {
        "viewer": seed["viewer_id"] if isinstance(seed["viewer_id"], uuid.UUID) else uuid.uuid4(),
        "member": uuid.uuid4(),
        "admin": uuid.uuid4(),
        "owner": uuid.uuid4(),
    }
    try:
        async with session_factory() as session:
            for role in ("member", "admin", "owner"):
                session.add(
                    OrganizationMember(
                        organization_id=org_id,
                        user_id=role_users[role],
                        role=role,
                    )
                )
            await session.commit()

        for role, uid in role_users.items():
            app = _build_app(db_engine, session_factory, actor_user_id=uid)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                r_assets = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets")
                r_trends = await client.get(f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends")
            assert r_assets.status_code == 200, f"{role} denied /assets"
            assert r_trends.status_code == 200, f"{role} denied /trends"
    finally:
        await _cleanup_orgs(session_factory, [org_id])
