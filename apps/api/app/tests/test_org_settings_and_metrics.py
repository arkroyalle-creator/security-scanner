"""Tests for Organization Settings API (GET/PATCH) and Prometheus /metrics exposition."""

import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.metrics import (
    KEY_AI_HALLUCINATION_REJECTIONS,
    KEY_AI_TRIAGE,
    KEY_PDF_FETCH_ATTEMPTS,
    KEY_PLUGIN_EXECUTIONS,
    KEY_SCAN_PHASE_COUNT,
    KEY_SCAN_PHASE_SUM,
    KEY_WORKER_HEARTBEATS,
    PROMETHEUS_CONTENT_TYPE,
)
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import AuditLog, Organization, OrganizationMember

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _MetricsRedisStub:
    """In-memory async Redis stub exposing hashes, counters, queues, and heartbeat ZSET."""

    def __init__(self, *, fail_reads: bool = False) -> None:
        self._fail_reads = fail_reads
        self.hashes: dict[str, dict[str, str]] = {
            KEY_SCAN_PHASE_SUM: {"scan": "1.25", "ai_triage": "0.80", "pdf_render": "0.45"},
            KEY_SCAN_PHASE_COUNT: {"scan": "2", "ai_triage": "2", "pdf_render": "2"},
            KEY_PLUGIN_EXECUTIONS: {
                "passive_http_hygiene|ok": "2",
                "dns_hygiene|ok": "2",
                "api_security|timeout": "1",
            },
            KEY_AI_TRIAGE: {
                "ollama|ckb": "3",
                "cache_l1|en": "5",
                "deterministic_fallback|ar": "1",
            },
            KEY_AI_HALLUCINATION_REJECTIONS: {"ollama": "1"},
        }
        self.strings: dict[str, str] = {KEY_PDF_FETCH_ATTEMPTS: "0"}
        self.zsets: dict[str, dict[str, float]] = {
            "queue:fast": {"job-1": 1.0, "job-2": 2.0},
            "queue:deep": {},
            KEY_WORKER_HEARTBEATS: {"hb:abcdef0123456789": time.time()},
        }

    async def ping(self) -> bool:
        return not self._fail_reads

    async def aclose(self) -> None:
        return None

    async def hgetall(self, key: str) -> dict[str, str]:
        if self._fail_reads:
            raise RedisConnectionError("Redis unavailable")
        return dict(self.hashes.get(key, {}))

    async def get(self, key: str) -> str | None:
        if self._fail_reads:
            raise RedisConnectionError("Redis unavailable")
        return self.strings.get(key)

    async def type(self, key: str) -> str:
        if self._fail_reads:
            raise RedisConnectionError("Redis unavailable")
        if key in self.zsets:
            return "zset"
        return "none"

    async def zcard(self, key: str) -> int:
        if self._fail_reads:
            raise RedisConnectionError("Redis unavailable")
        return len(self.zsets.get(key, {}))

    async def zcount(self, key: str, min_score: float, max_score: Any) -> int:
        if self._fail_reads:
            raise RedisConnectionError("Redis unavailable")
        members = self.zsets.get(key, {})
        return sum(1 for score in members.values() if score >= float(min_score))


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
    actor_user_id: uuid.UUID,
    redis_stub: _MetricsRedisStub | None = None,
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
    app.dependency_overrides[get_redis] = lambda: (
        redis_stub if redis_stub is not None else _MetricsRedisStub()
    )
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_members(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    member_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    async with session_factory() as session:
        org = Organization(
            name="Settings Test Org",
            slug=f"org-settings-{uuid.uuid4().hex[:10]}",
            plan_tier="pro",
            max_domains=20,
            max_scans_per_month=300,
            report_language="en",
        )
        session.add(org)
        await session.flush()
        session.add_all([
            OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
            OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"),
            OrganizationMember(organization_id=org.id, user_id=member_id, role="member"),
            OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
        ])
        await session.commit()
        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "member_id": member_id,
            "viewer_id": viewer_id,
        }


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id == org_id))
        await session.commit()


# ---------------------------------------------------------------------------
# 1. Organization Settings API Tests (GET/PATCH + RBAC + Audit Logs)
# ---------------------------------------------------------------------------


async def test_org_settings_viewer_reads_and_admin_updates_with_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_members(session_factory)
    org_id = seed["org_id"]
    try:
        # Viewer can read settings.
        viewer_app = _build_app(db_engine, session_factory, actor_user_id=seed["viewer_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=viewer_app),
            base_url="http://testserver",
        ) as viewer_client:
            get_resp = await viewer_client.get(f"/api/v1/orgs/{org_id}/settings")
            assert get_resp.status_code == 200
            assert get_resp.json() == {
                "organization_id": str(org_id),
                "name": "Settings Test Org",
                "plan_tier": "pro",
                "report_language": "en",
                "max_domains": 20,
                "max_scans_per_month": 300,
                "brand_display_name": None,
                "brand_primary_color": None,
                "brand_logo_data_uri": None,
                "white_label_enabled": False,
            }

            # Viewer cannot PATCH settings -> 403.
            denied = await viewer_client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"report_language": "ckb"},
            )
            assert denied.status_code == 403

        # Member also cannot PATCH settings -> 403.
        member_app = _build_app(db_engine, session_factory, actor_user_id=seed["member_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=member_app),
            base_url="http://testserver",
        ) as member_client:
            denied_member = await member_client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"report_language": "ar"},
            )
            assert denied_member.status_code == 403

        # Admin can update report_language to ckb and ar; invalid language rejected with 422.
        admin_app = _build_app(db_engine, session_factory, actor_user_id=seed["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=admin_app),
            base_url="http://testserver",
        ) as admin_client:
            patch_ckb = await admin_client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"report_language": "ckb"},
            )
            assert patch_ckb.status_code == 200
            assert patch_ckb.json()["report_language"] == "ckb"

            patch_ar = await admin_client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"report_language": "ar"},
            )
            assert patch_ar.status_code == 200
            assert patch_ar.json()["report_language"] == "ar"

            invalid_lang = await admin_client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"report_language": "fr"},
            )
            assert invalid_lang.status_code == 422

        # Verify append-only org.settings_updated audit logs exist.
        async with session_factory() as session:
            audits = (
                await session.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "org.settings_updated",
                    )
                    .order_by(AuditLog.created_at.asc())
                )
            ).scalars().all()
            assert len(audits) == 2
            assert audits[0].event_metadata["previous_report_language"] == "en"
            assert audits[0].event_metadata["report_language"] == "ckb"
            assert audits[1].event_metadata["previous_report_language"] == "ckb"
            assert audits[1].event_metadata["report_language"] == "ar"
    finally:
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 2. Prometheus /metrics Exposition & Bounded-Cardinality Tests
# ---------------------------------------------------------------------------


async def test_metrics_endpoint_exposes_bounded_api_and_worker_slo_metrics(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_members(session_factory)
    org_id = seed["org_id"]
    redis_stub = _MetricsRedisStub()
    try:
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["owner_id"],
            redis_stub=redis_stub,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Trigger a tenant-scoped route + an unmatched 404 path containing a UUID.
            settings_resp = await client.get(f"/api/v1/orgs/{org_id}/settings")
            assert settings_resp.status_code == 200
            random_id = str(uuid.uuid4())
            not_found_resp = await client.get(f"/unknown-path/{random_id}")
            assert not_found_resp.status_code == 404

            metrics_resp = await client.get("/metrics")

        assert metrics_resp.status_code == 200
        assert metrics_resp.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
        body = metrics_resp.text

        # API route templates are bounded (NEVER raw tenant UUIDs or arbitrary 404 paths).
        assert str(org_id) not in body
        assert random_id not in body
        assert (
            'secscan_http_requests_total{method="GET",'
            'path_template="/api/v1/orgs/{org_id}/settings",status_class="2xx"} 1'
        ) in body
        assert (
            'secscan_http_requests_total{method="GET",'
            'path_template="/unmatched",status_class="4xx"} 1'
        ) in body
        assert 'secscan_http_request_duration_seconds_bucket{method="GET",' in body
        assert 'le="5.0"' in body
        assert 'le="+Inf"' in body

        # Bridged Worker SLO metrics rendered cleanly.
        assert 'secscan_scan_phase_duration_seconds_sum{phase="scan"} 1.25' in body
        assert 'secscan_scan_phase_duration_seconds_count{phase="scan"} 2' in body
        assert (
            'secscan_plugin_executions_total{plugin="passive_http_hygiene",outcome="ok"} 2'
            in body
        )
        assert 'secscan_ai_triage_total{source="ollama",language="ckb"} 3' in body
        assert 'secscan_ai_triage_total{source="cache_l1",language="en"} 5' in body
        assert 'secscan_ai_hallucination_rejections_total{provider="ollama"} 1' in body
        assert "secscan_pdf_render_fetch_attempts_total 0" in body
        assert 'secscan_queue_depth{queue="fast"} 2' in body
        assert 'secscan_queue_depth{queue="deep"} 0' in body
        assert "secscan_worker_active_heartbeats 1" in body
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_metrics_endpoint_degrades_gracefully_when_redis_is_down(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    app = _build_app(
        db_engine,
        session_factory,
        actor_user_id=uuid.uuid4(),
        redis_stub=_MetricsRedisStub(fail_reads=True),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        resp = await client.get("/metrics")

    assert resp.status_code == 200
    assert resp.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
    assert "secscan_pdf_render_fetch_attempts_total 0" in resp.text
    assert 'secscan_queue_depth{queue="fast"} 0' in resp.text
    assert "secscan_worker_active_heartbeats 0" in resp.text
