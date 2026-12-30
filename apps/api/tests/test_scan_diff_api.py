"""Build #22 integration tests for GET /api/v1/orgs/{org_id}/scans/{scan_id}/diff & metrics."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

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
from app.core.metrics import KEY_SCHEDULED_SCANS_DISPATCHED
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    Domain,
    Finding,
    FindingEvent,
    Organization,
    OrganizationMember,
    ScanJob,
)
from app.services.api_key_service import ApiKeyService

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _MetricsRedisStub:
    def __init__(self, initial: dict[str, str] | None = None) -> None:
        self._store: dict[str, str] = dict(initial or {})

    async def ping(self) -> bool:
        return True

    async def get(self, key: str) -> str | None:
        return self._store.get(key)

    async def aclose(self) -> None:
        return None


class _RecordingScanQueue:
    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, domain_id, queue_name)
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
        log_level="INFO",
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
    redis_stub: _MetricsRedisStub | None = None,
) -> FastAPI:
    app = create_app(settings=_test_settings())
    active_redis = redis_stub if redis_stub is not None else _MetricsRedisStub()

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: active_redis
    app.dependency_overrides[get_scan_queue] = lambda: _RecordingScanQueue()
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_and_domain(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str = "diff",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, str]:
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    hostname = f"{slug}.example.com"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Org {slug}",
            slug=slug,
            plan_tier="pro",
            max_domains=10,
            max_subdomains_per_domain=300,
            max_scans_per_month=60,
        )
        session.add(org)
        await session.flush()

        session.add_all(
            [
                OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
                OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
            ]
        )

        domain = Domain(
            organization_id=org.id,
            hostname=hostname,
            verification_token=f"secscan-verify={'c' * 64}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
            scan_cadence="weekly",
        )
        session.add(domain)
        await session.commit()
        return (org.id, domain.id, owner_id, viewer_id, hostname)


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_scan_diff_baseline_completed_scan(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, domain_id, _owner_id, viewer_id, hostname = await _seed_org_and_domain(
        session_factory,
        prefix="base",
    )
    now = datetime.now(UTC)
    try:
        async with session_factory() as session:
            scan1 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="completed",
                score=82,
                findings_summary={"high": 1, "medium": 1, "total": 2},
                started_at=now - timedelta(minutes=3),
                completed_at=now - timedelta(minutes=1),
                created_at=now - timedelta(minutes=3),
                updated_at=now - timedelta(minutes=1),
            )
            session.add(scan1)
            await session.flush()

            f1 = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan1.id,
                last_scan_id=scan1.id,
                fingerprint=f"fp-base-1-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/",
                plugin_id="passive_http_hygiene",
                title="Missing Strict-Transport-Security Header",
                severity="high",
                status="open",
                cvss_score=Decimal("7.4"),
                cwe_id="CWE-319",
                evidence={"location": f"https://{hostname}/"},
                first_seen_at=now - timedelta(minutes=2),
                last_seen_at=now - timedelta(minutes=2),
            )
            f2 = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan1.id,
                last_scan_id=scan1.id,
                fingerprint=f"fp-base-2-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/login",
                plugin_id="passive_http_hygiene",
                title="Missing Content-Security-Policy Header",
                severity="medium",
                status="open",
                cvss_score=Decimal("5.3"),
                cwe_id="CWE-693",
                evidence={"location": f"https://{hostname}/login"},
                first_seen_at=now - timedelta(minutes=2),
                last_seen_at=now - timedelta(minutes=2),
            )
            session.add_all([f1, f2])
            await session.flush()

            session.add_all(
                [
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f1.id,
                        scan_job_id=scan1.id,
                        event_type="detected",
                        new_status="open",
                        created_at=now - timedelta(minutes=2),
                    ),
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f2.id,
                        scan_job_id=scan1.id,
                        event_type="detected",
                        new_status="open",
                        created_at=now - timedelta(minutes=2),
                    ),
                ]
            )
            await session.commit()
            scan1_id = scan1.id

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/scans/{scan1_id}/diff")

        assert resp.status_code == 200
        body = resp.json()
        assert body["scan_id"] == str(scan1_id)
        assert body["domain_id"] == str(domain_id)
        assert body["domain_name"] == hostname
        assert body["is_baseline"] is True
        assert body["previous_scan_id"] is None
        assert body["previous_completed_at"] is None
        assert body["current_score"] == 82
        assert body["previous_score"] is None
        assert body["score_delta"] is None
        assert body["summary"] == {
            "new_count": 2,
            "reopened_count": 0,
            "resolved_count": 0,
            "persistent_count": 0,
        }
        assert len(body["new_findings"]) == 2
        # High severity ordered before medium.
        assert body["new_findings"][0]["severity"] == "high"
        assert body["new_findings"][0]["plugin_name"] == "passive_http_hygiene"
        assert body["new_findings"][0]["target_url"] == f"https://{hostname}/"
        assert body["new_findings"][0]["cwe_id"] == "CWE-319"
        assert body["new_findings"][0]["cvss_score"] == 7.4
        assert body["reopened_findings"] == []
        assert body["resolved_findings"] == []
        assert body["persistent_findings"] == []
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_scan_diff_second_scan_categorizes_new_reopened_resolved_persistent(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, domain_id, _owner_id, viewer_id, hostname = await _seed_org_and_domain(
        session_factory,
        prefix="delta",
    )
    now = datetime.now(UTC)
    t1 = now - timedelta(hours=2)
    t2 = now - timedelta(minutes=10)
    try:
        async with session_factory() as session:
            scan1 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="scheduled",
                status="completed",
                score=72,
                findings_summary={"high": 1, "medium": 1, "total": 2},
                started_at=t1 - timedelta(minutes=2),
                completed_at=t1,
                created_at=t1 - timedelta(minutes=2),
                updated_at=t1,
            )
            scan2 = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="scheduled",
                status="completed",
                score=86,
                findings_summary={"critical": 1, "high": 1, "medium": 1, "total": 3},
                started_at=t2 - timedelta(minutes=2),
                completed_at=t2,
                created_at=t2 - timedelta(minutes=2),
                updated_at=t2,
            )
            session.add_all([scan1, scan2])
            await session.flush()

            # Persistent finding (seen in scan1 and still open in scan2)
            f_persistent = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan1.id,
                last_scan_id=scan2.id,
                fingerprint=f"fp-pers-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/",
                plugin_id="passive_http_hygiene",
                title="Missing Permissions-Policy Header",
                severity="low",
                status="open",
                cwe_id="CWE-693",
                evidence={},
                first_seen_at=t1,
                last_seen_at=t2,
            )
            # Resolved finding (detected in scan1, resolved in scan2)
            f_resolved = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan1.id,
                last_scan_id=scan2.id,
                fingerprint=f"fp-res-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/api/openapi.json",
                plugin_id="api_security",
                title="Unauthenticated OpenAPI Schema Exposed",
                severity="medium",
                status="fixed",
                cwe_id="CWE-200",
                evidence={},
                first_seen_at=t1,
                last_seen_at=t1,
                resolved_at=t2,
            )
            # New finding (detected in scan2)
            f_new = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan2.id,
                last_scan_id=scan2.id,
                fingerprint=f"fp-new-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/app.js.map",
                plugin_id="js_analyzer",
                title="Public JavaScript Source Map Exposed",
                severity="high",
                status="open",
                cvss_score=Decimal("7.5"),
                cwe_id="CWE-540",
                evidence={},
                first_seen_at=t2,
                last_seen_at=t2,
            )
            # Reopened regression (reopened in scan2)
            f_reopened = Finding(
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan1.id,
                last_scan_id=scan2.id,
                fingerprint=f"fp-reopen-{uuid.uuid4().hex}",
                normalized_target=f"https://{hostname}/",
                plugin_id="tls_deep_audit",
                title="Deprecated TLS 1.1 Supported",
                severity="critical",
                status="open",
                cvss_score=Decimal("9.1"),
                cwe_id="CWE-327",
                evidence={},
                first_seen_at=t1,
                last_seen_at=t2,
            )
            session.add_all([f_persistent, f_resolved, f_new, f_reopened])
            await session.flush()

            session.add_all(
                [
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f_persistent.id,
                        scan_job_id=scan1.id,
                        event_type="detected",
                        new_status="open",
                        created_at=t1,
                    ),
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f_resolved.id,
                        scan_job_id=scan1.id,
                        event_type="detected",
                        new_status="open",
                        created_at=t1,
                    ),
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f_resolved.id,
                        scan_job_id=scan2.id,
                        event_type="resolved",
                        previous_status="open",
                        new_status="fixed",
                        created_at=t2,
                    ),
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f_new.id,
                        scan_job_id=scan2.id,
                        event_type="detected",
                        new_status="open",
                        created_at=t2,
                    ),
                    FindingEvent(
                        organization_id=org_id,
                        finding_id=f_reopened.id,
                        scan_job_id=scan2.id,
                        event_type="reopened",
                        previous_status="fixed",
                        new_status="open",
                        created_at=t2,
                    ),
                ]
            )
            await session.commit()
            scan1_id = scan1.id
            scan2_id = scan2.id
            f_pers_id = str(f_persistent.id)
            f_res_id = str(f_resolved.id)
            f_new_id = str(f_new.id)
            f_reopen_id = str(f_reopened.id)

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/scans/{scan2_id}/diff")

        assert resp.status_code == 200
        body = resp.json()
        assert body["is_baseline"] is False
        assert body["previous_scan_id"] == str(scan1_id)
        assert body["current_score"] == 86
        assert body["previous_score"] == 72
        assert body["score_delta"] == 14
        assert body["summary"] == {
            "new_count": 1,
            "reopened_count": 1,
            "resolved_count": 1,
            "persistent_count": 1,
        }
        assert [i["finding_id"] for i in body["new_findings"]] == [f_new_id]
        assert [i["finding_id"] for i in body["reopened_findings"]] == [f_reopen_id]
        assert [i["finding_id"] for i in body["resolved_findings"]] == [f_res_id]
        assert [i["finding_id"] for i in body["persistent_findings"]] == [f_pers_id]
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_scan_diff_rejects_non_completed_scans_with_409_conflict(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, domain_id, _owner_id, viewer_id, _hostname = await _seed_org_and_domain(
        session_factory,
        prefix="pending",
    )
    try:
        async with session_factory() as session:
            queued_scan = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="queued",
            )
            running_scan = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="running",
            )
            session.add_all([queued_scan, running_scan])
            await session.commit()
            queued_id = queued_scan.id
            running_id = running_scan.id

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_queued = await client.get(f"/api/v1/orgs/{org_id}/scans/{queued_id}/diff")
            r_running = await client.get(f"/api/v1/orgs/{org_id}/scans/{running_id}/diff")

        assert r_queued.status_code == 409
        assert "completed scans" in r_queued.json()["detail"].lower()
        assert r_running.status_code == 409
        assert "completed scans" in r_running.json()["detail"].lower()
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_scan_diff_enforces_cross_org_rls_404_and_api_key_scopes(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_a_id, dom_a_id, owner_a_id, _viewer_a_id, _host_a = await _seed_org_and_domain(
        session_factory,
        prefix="orga",
    )
    org_b_id, _dom_b_id, _owner_b_id, viewer_b_id, _host_b = await _seed_org_and_domain(
        session_factory,
        prefix="orgb",
    )
    now = datetime.now(UTC)
    settings = _test_settings()
    try:
        async with session_factory() as session:
            scan_a = ScanJob(
                organization_id=org_a_id,
                domain_id=dom_a_id,
                trigger_type="manual",
                status="completed",
                score=90,
                findings_summary={},
                completed_at=now,
            )
            session.add(scan_a)
            await session.flush()
            scan_a_id = scan_a.id

            key_service = ApiKeyService(session=session, settings=settings)
            owner_auth = AuthContext(
                user_id=owner_a_id,
                organization_id=org_a_id,
                role="owner",
                auth_method="jwt",
            )
            _, key_with_scans_read = await key_service.create_api_key(
                owner_auth,
                name="CI Diff Reader",
                scopes=["scans:read"],
                ip_address="127.0.0.1",
            )
            _, key_without_scans_read = await key_service.create_api_key(
                owner_auth,
                name="Findings Only Key",
                scopes=["findings:read"],
                ip_address="127.0.0.1",
            )

        # 1. Cross-org request by Org B viewer for Org A's scan -> 404 Not Found
        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://test",
        ) as client_b:
            cross_resp = await client_b.get(f"/api/v1/orgs/{org_b_id}/scans/{scan_a_id}/diff")
        assert cross_resp.status_code == 404

        # 2. Scoped X-API-Key auth (no human override)
        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://test",
        ) as client_key:
            ok_resp = await client_key.get(
                f"/api/v1/orgs/{org_a_id}/scans/{scan_a_id}/diff",
                headers={"X-API-Key": key_with_scans_read},
            )
            forbidden_resp = await client_key.get(
                f"/api/v1/orgs/{org_a_id}/scans/{scan_a_id}/diff",
                headers={"X-API-Key": key_without_scans_read},
            )

        assert ok_resp.status_code == 200
        assert ok_resp.json()["scan_id"] == str(scan_a_id)
        assert forbidden_resp.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, [org_a_id, org_b_id])


async def test_metrics_exposes_scheduled_scans_dispatched_total(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    # Default 0 when Redis key is absent
    app_default = _build_app(
        db_engine,
        session_factory,
        redis_stub=_MetricsRedisStub(),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_default),
        base_url="http://test",
    ) as client:
        r0 = await client.get("/metrics")
    assert r0.status_code == 200
    assert "secscan_scheduled_scans_dispatched_total 0" in r0.text

    # Reflects live Redis counter when populated by worker scheduler
    app_live = _build_app(
        db_engine,
        session_factory,
        redis_stub=_MetricsRedisStub({KEY_SCHEDULED_SCANS_DISPATCHED: "17"}),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_live),
        base_url="http://test",
    ) as client:
        r1 = await client.get("/metrics")
    assert r1.status_code == 200
    assert "secscan_scheduled_scans_dispatched_total 17" in r1.text
