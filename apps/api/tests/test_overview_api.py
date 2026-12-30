"""Build #24 integration tests for GET /api/v1/orgs/{org_id}/overview (MTTR & 14d expiries)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import AuthContext, get_current_user_id
from app.core.config import Settings, get_settings
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    Asset,
    Domain,
    Finding,
    Organization,
    OrganizationMember,
    ScanJob,
)
from app.services.api_key_service import ApiKeyService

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
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _test_settings() -> Settings:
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
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID | None = None,
) -> FastAPI:
    app = create_app(settings=_test_settings())

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_overview_empty_org_baseline(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    viewer_id = uuid.uuid4()
    slug = f"empty-ov-{uuid.uuid4().hex[:8]}"
    async with session_factory() as session:
        org = Organization(name="Empty Org", slug=slug, plan_tier="free")
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"))
        await session.commit()
        org_id = org.id

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/overview")

        assert resp.status_code == 200
        body = resp.json()
        assert body["organization_id"] == str(org_id)
        assert body["posture"] == {
            "average_security_score": None,
            "grade": None,
            "total_domains": 0,
            "verified_domains": 0,
            "active_assets": 0,
            "open_critical": 0,
            "open_high": 0,
            "open_medium": 0,
            "open_low": 0,
            "open_info": 0,
            "total_open_findings": 0,
            "accepted_risk_count": 0,
            "false_positive_count": 0,
        }
        assert body["mttr"] == {
            "resolved_count": 0,
            "mttr_hours": None,
            "mttr_by_severity": {
                "critical": None,
                "high": None,
                "medium": None,
                "low": None,
            },
        }
        assert body["expiring_soon"] == []
        assert body["domains"] == []
        assert body["recent_scans"] == []
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_overview_full_posture_mttr_expiries_leaderboard_and_recent_scans(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    viewer_id = uuid.uuid4()
    slug = f"full-ov-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(name="Executive Corp", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"))

        # Two verified domains: scores 80 and 60 -> average 70.0 (Grade C).
        d_strong = Domain(
            organization_id=org.id,
            hostname=f"strong-{slug}.example.com",
            verification_token=f"secscan-verify={'1' * 64}",
            is_verified=True,
            verified_at=now - timedelta(days=10),
            verification_expires_at=now + timedelta(days=60),
            last_security_score=80,
            scan_cadence="weekly",
        )
        d_weak = Domain(
            organization_id=org.id,
            hostname=f"weak-{slug}.example.com",
            verification_token=f"secscan-verify={'2' * 64}",
            is_verified=True,
            verified_at=now - timedelta(days=88),
            # Expiring in 2 days -> critical urgency in expiring_soon!
            verification_expires_at=now + timedelta(days=2, hours=2),
            last_security_score=60,
            scan_cadence="daily",
        )
        session.add_all([d_strong, d_weak])
        await session.flush()

        # Assets: 1 TLS expiring in 5d (warning), 1 TLS expiring in 45d (excluded)
        a_expiring = Asset(
            organization_id=org.id,
            domain_id=d_strong.id,
            asset_type="http_service",
            value=f"https://api.{d_strong.hostname}",
            is_active=True,
            tls_expires_at=now + timedelta(days=5, hours=2),
        )
        a_far = Asset(
            organization_id=org.id,
            domain_id=d_strong.id,
            asset_type="http_service",
            value=f"https://cdn.{d_strong.hostname}",
            is_active=True,
            tls_expires_at=now + timedelta(days=45),
        )
        session.add_all([a_expiring, a_far])
        await session.flush()

        # Scans: 2 completed on strong (72 -> 80 => delta +8), 1 completed on weak (60)
        s_strong_prev = ScanJob(
            organization_id=org.id,
            domain_id=d_strong.id,
            trigger_type="scheduled",
            status="completed",
            score=72,
            findings_summary={},
            created_at=now - timedelta(days=7),
            completed_at=now - timedelta(days=7) + timedelta(minutes=2),
        )
        s_weak = ScanJob(
            organization_id=org.id,
            domain_id=d_weak.id,
            trigger_type="manual",
            status="completed",
            score=60,
            findings_summary={},
            created_at=now - timedelta(hours=4),
            completed_at=now - timedelta(hours=4) + timedelta(minutes=2),
        )
        s_strong_latest = ScanJob(
            organization_id=org.id,
            domain_id=d_strong.id,
            trigger_type="scheduled",
            status="completed",
            score=80,
            findings_summary={},
            created_at=now - timedelta(hours=1),
            completed_at=now - timedelta(hours=1) + timedelta(minutes=2),
        )
        session.add_all([s_strong_prev, s_weak, s_strong_latest])
        await session.flush()

        # Open findings across severities + suppressed + 2 resolved with exact MTTR deltas
        findings = [
            Finding(
                organization_id=org.id,
                domain_id=d_weak.id,
                fingerprint=f"fp-c-{uuid.uuid4().hex}",
                plugin_id="tls_deep_audit",
                title="Expired Root Chain",
                severity="critical",
                status="open",
                evidence={},
            ),
            Finding(
                organization_id=org.id,
                domain_id=d_weak.id,
                fingerprint=f"fp-h-{uuid.uuid4().hex}",
                plugin_id="passive_http_hygiene",
                title="Missing HSTS",
                severity="high",
                status="open",
                evidence={},
            ),
            Finding(
                organization_id=org.id,
                domain_id=d_strong.id,
                fingerprint=f"fp-m-{uuid.uuid4().hex}",
                plugin_id="passive_http_hygiene",
                title="Missing CSP",
                severity="medium",
                status="open",
                evidence={},
            ),
            Finding(
                organization_id=org.id,
                domain_id=d_strong.id,
                fingerprint=f"fp-l-{uuid.uuid4().hex}",
                plugin_id="email_security",
                title="Missing MTA-STS",
                severity="low",
                status="open",
                evidence={},
            ),
            # Accepted risk expiring in 10 days -> warning in expiring_soon
            Finding(
                organization_id=org.id,
                domain_id=d_strong.id,
                fingerprint=f"fp-ar-{uuid.uuid4().hex}",
                plugin_id="api_security",
                title="Legacy Swagger Endpoint",
                severity="medium",
                status="accepted_risk",
                risk_accepted_until=now + timedelta(days=10, hours=2),
                suppression_reason="Pending v2 gateway cutover",
                evidence={},
            ),
            # False positive
            Finding(
                organization_id=org.id,
                domain_id=d_strong.id,
                fingerprint=f"fp-fp-{uuid.uuid4().hex}",
                plugin_id="js_analyzer",
                title="Public Firebase Config Key",
                severity="info",
                status="false_positive",
                suppression_reason="Intentional client key",
                evidence={},
            ),
            # Resolved #1: critical resolved in 36.0 hours
            Finding(
                organization_id=org.id,
                domain_id=d_weak.id,
                fingerprint=f"fp-res1-{uuid.uuid4().hex}",
                plugin_id="js_analyzer",
                title="Leaked API Token",
                severity="critical",
                status="fixed",
                first_seen_at=now - timedelta(hours=40),
                resolved_at=now - timedelta(hours=4),
                evidence={},
            ),
            # Resolved #2: high resolved in 12.0 hours
            Finding(
                organization_id=org.id,
                domain_id=d_strong.id,
                fingerprint=f"fp-res2-{uuid.uuid4().hex}",
                plugin_id="passive_http_hygiene",
                title="Wildcard CORS",
                severity="high",
                status="fixed",
                first_seen_at=now - timedelta(hours=14),
                resolved_at=now - timedelta(hours=2),
                evidence={},
            ),
        ]
        session.add_all(findings)
        await session.commit()

        org_id = org.id
        weak_id = str(d_weak.id)
        strong_id = str(d_strong.id)
        exp_asset_id = str(a_expiring.id)
        far_asset_id = str(a_far.id)
        latest_strong_scan_id = str(s_strong_latest.id)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/overview")

        assert resp.status_code == 200
        body = resp.json()

        # Posture summary
        posture = body["posture"]
        assert posture["average_security_score"] == 70.0
        assert posture["grade"] == "C"
        assert posture["total_domains"] == 2
        assert posture["verified_domains"] == 2
        assert posture["active_assets"] == 2
        assert posture["open_critical"] == 1
        assert posture["open_high"] == 1
        assert posture["open_medium"] == 1
        assert posture["open_low"] == 1
        assert posture["open_info"] == 0
        assert posture["total_open_findings"] == 4
        assert posture["accepted_risk_count"] == 1
        assert posture["false_positive_count"] == 1

        # MTTR: mean(36.0, 12.0) = 24.0h
        mttr = body["mttr"]
        assert mttr["resolved_count"] == 2
        assert mttr["mttr_hours"] == 24.0
        assert mttr["mttr_by_severity"] == {
            "critical": 36.0,
            "high": 12.0,
            "medium": None,
            "low": None,
        }

        # Expiring soon: 3 items sorted by expires_at ASC; 45-day asset excluded
        expiring = body["expiring_soon"]
        assert len(expiring) == 3
        assert [item["category"] for item in expiring] == [
            "domain_verification",
            "tls_certificate",
            "risk_acceptance",
        ]
        assert [item["urgency"] for item in expiring] == ["critical", "warning", "warning"]
        assert expiring[0]["days_remaining"] == 2
        assert expiring[1]["resource_id"] == exp_asset_id
        assert expiring[1]["days_remaining"] == 5
        assert expiring[2]["days_remaining"] == 10
        assert all(item["resource_id"] != far_asset_id for item in expiring)

        # Domains leaderboard: worst score first (60 before 80)
        doms = body["domains"]
        assert [d["domain_id"] for d in doms] == [weak_id, strong_id]
        assert doms[0]["last_security_score"] == 60
        assert doms[0]["open_critical"] == 1
        assert doms[0]["open_high"] == 1
        assert doms[1]["last_security_score"] == 80

        # Recent scans: newest first, with score_delta=+8 on strong's latest scan
        scans = body["recent_scans"]
        assert len(scans) == 3
        assert scans[0]["scan_id"] == latest_strong_scan_id
        assert scans[0]["security_score"] == 80
        assert scans[0]["score_delta"] == 8
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_overview_multi_tenant_isolation_and_scoped_api_key(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    owner_a = uuid.uuid4()
    viewer_b = uuid.uuid4()
    now = datetime.now(UTC)
    settings = _test_settings()

    async with session_factory() as session:
        org_a = Organization(name="Org A", slug=f"ova-{uuid.uuid4().hex[:8]}", plan_tier="pro")
        org_b = Organization(name="Org B", slug=f"ovb-{uuid.uuid4().hex[:8]}", plan_tier="pro")
        session.add_all([org_a, org_b])
        await session.flush()

        session.add_all(
            [
                OrganizationMember(organization_id=org_a.id, user_id=owner_a, role="owner"),
                OrganizationMember(organization_id=org_b.id, user_id=viewer_b, role="viewer"),
            ]
        )
        session.add(
            Domain(
                organization_id=org_a.id,
                hostname=f"secret-{org_a.id.hex[:6]}.example.com",
                verification_token=f"secscan-verify={'9' * 64}",
                is_verified=True,
                verified_at=now,
                verification_expires_at=now + timedelta(days=2),
                last_security_score=55,
            )
        )
        await session.flush()

        key_service = ApiKeyService(session=session, settings=settings)
        owner_auth = AuthContext(
            user_id=owner_a,
            organization_id=org_a.id,
            role="owner",
            auth_method="jwt",
        )
        _, read_key = await key_service.create_api_key(
            owner_auth,
            name="Overview Reader",
            scopes=["findings:read"],
            ip_address="127.0.0.1",
        )
        _, write_only_key = await key_service.create_api_key(
            owner_auth,
            name="Trigger Only Key",
            scopes=["scans:trigger"],
            ip_address="127.0.0.1",
        )
        org_a_id = org_a.id
        org_b_id = org_b.id

    try:
        # 1. Org B viewer cannot access Org A overview (403) and sees zero Org A data on own org
        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://test",
        ) as client_b:
            r_cross = await client_b.get(f"/api/v1/orgs/{org_a_id}/overview")
            assert r_cross.status_code == 403

            r_own = await client_b.get(f"/api/v1/orgs/{org_b_id}/overview")
            assert r_own.status_code == 200
            assert r_own.json()["posture"]["total_domains"] == 0
            assert r_own.json()["expiring_soon"] == []

        # 2. Scoped X-API-Key: read scope -> 200; trigger-only scope -> 403
        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://test",
        ) as client_key:
            r_ok = await client_key.get(
                f"/api/v1/orgs/{org_a_id}/overview",
                headers={"X-API-Key": read_key},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["posture"]["total_domains"] == 1

            r_forbidden = await client_key.get(
                f"/api/v1/orgs/{org_a_id}/overview",
                headers={"X-API-Key": write_only_key},
            )
            assert r_forbidden.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, [org_a_id, org_b_id])
