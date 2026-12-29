"""Integration tests for Scan Orchestration API v1, quotas, INV-01, RBAC, and findings."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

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

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.repositories import scan_repo
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    Asset,
    AuditLog,
    Domain,
    Finding,
    Organization,
    OrganizationMember,
    ScanJob,
)


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _RecordingScanQueue:
    def __init__(self, *, fail_with: Exception | None = None) -> None:
        self.enqueued: list[dict[str, str]] = []
        self._fail_with = fail_with

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        if self._fail_with is not None:
            raise self._fail_with
        self.enqueued.append({
            "scan_job_id": str(scan_job_id),
            "organization_id": str(organization_id),
            "domain_id": str(domain_id),
            "queue_name": queue_name,
        })
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        if self._fail_with is not None:
            raise self._fail_with
        self.enqueued.append({
            "purge_job_id": str(purge_job_id),
            "organization_id": str(organization_id),
            "queue_name": queue_name,
        })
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
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_scans_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
    scan_queue: _RecordingScanQueue,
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
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    app.dependency_overrides[get_scan_queue] = lambda: scan_queue
    return app


async def _seed_org_member_domain(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plan_tier: str = "starter",
    role: str = "member",
    is_verified: bool = True,
    expires_delta: timedelta | None = timedelta(days=90),
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    user_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with session_factory() as session:
        org = Organization(
            name=f"Scan Org {uuid.uuid4().hex[:6]}",
            slug=f"scan-org-{uuid.uuid4().hex[:10]}",
            plan_tier=plan_tier,
            max_domains=10,
        )
        session.add(org)
        await session.flush()

        session.add(OrganizationMember(organization_id=org.id, user_id=user_id, role=role))
        domain = Domain(
            organization_id=org.id,
            hostname=f"scan-{uuid.uuid4().hex[:8]}.example.com",
            verification_token=f"secscan-verify={'d' * 64}",
            is_verified=is_verified,
            verified_at=now if is_verified else None,
            verification_expires_at=(now + expires_delta) if expires_delta is not None else None,
        )
        session.add(domain)
        await session.commit()
        return (org.id, user_id, domain.id)


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_trigger_scan_on_verified_domain_enqueues_and_audits(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, member_id, domain_id = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        queue = _RecordingScanQueue()
        app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=member_id,
            scan_queue=queue,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id), "trigger_type": "manual"},
            )

        assert resp.status_code == 202
        body = resp.json()
        assert body["status"] == "queued"
        assert body["domain_id"] == str(domain_id)
        assert body["organization_id"] == str(org_id)
        assert len(queue.enqueued) == 1
        assert queue.enqueued[0]["scan_job_id"] == body["id"]
        assert queue.enqueued[0]["queue_name"] == "queue:fast"

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "scan.triggered",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert str(logs[0].resource_id) == body["id"]
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_trigger_scan_rejects_unverified_or_expired_domain_inv01(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_unv, user_unv, dom_unv = await _seed_org_member_domain(
            session_factory,
            is_verified=False,
        )
        org_exp, user_exp, dom_exp = await _seed_org_member_domain(
            session_factory,
            is_verified=True,
            expires_delta=timedelta(hours=-1),
        )
        org_ids.extend([org_unv, org_exp])

        queue = _RecordingScanQueue()
        for org_id, user_id, domain_id in (
            (org_unv, user_unv, dom_unv),
            (org_exp, user_exp, dom_exp),
        ):
            app = _build_scans_app(
                db_engine,
                session_factory,
                actor_user_id=user_id,
                scan_queue=queue,
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp = await client.post(
                    f"/api/v1/orgs/{org_id}/scans",
                    json={"domain_id": str(domain_id)},
                )
            assert resp.status_code == 403
            assert resp.headers["content-type"].startswith("application/problem+json")
            assert resp.json()["type"] == "urn:secscan:error:domain-not-verified"

        assert queue.enqueued == []
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_trigger_scan_missing_domain_returns_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, _ = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(uuid.uuid4())},
            )
        assert resp.status_code == 404
        assert resp.json()["type"] == "urn:secscan:error:domain-not-found"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_viewer_cannot_trigger_or_cancel_scan_but_can_read(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, member_id, domain_id = await _seed_org_member_domain(session_factory, role="member")
        org_ids.append(org_id)
        viewer_id = uuid.uuid4()
        async with session_factory() as session:
            session.add(
                OrganizationMember(organization_id=org_id, user_id=viewer_id, role="viewer"),
            )
            await session.commit()

        queue = _RecordingScanQueue()
        member_app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=member_id,
            scan_queue=queue,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=member_app),
            base_url="http://testserver",
        ) as member_client:
            created = await member_client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert created.status_code == 202
            scan_id = created.json()["id"]

        viewer_app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=viewer_id,
            scan_queue=queue,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=viewer_app),
            base_url="http://testserver",
        ) as viewer_client:
            assert (
                await viewer_client.post(
                    f"/api/v1/orgs/{org_id}/scans",
                    json={"domain_id": str(domain_id)},
                )
            ).status_code == 403
            assert (
                await viewer_client.post(f"/api/v1/orgs/{org_id}/scans/{scan_id}/cancel")
            ).status_code == 403
            assert (await viewer_client.get(f"/api/v1/orgs/{org_id}/scans")).status_code == 200
            assert (
                await viewer_client.get(f"/api/v1/orgs/{org_id}/scans/{scan_id}")
            ).status_code == 200
            assert (
                await viewer_client.get(f"/api/v1/orgs/{org_id}/scans/{scan_id}/findings")
            ).status_code == 200
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_cross_tenant_scan_access_blocked_with_404_and_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_a, admin_a, _dom_a = await _seed_org_member_domain(session_factory, role="admin")
        org_b, admin_b, dom_b = await _seed_org_member_domain(session_factory, role="admin")
        org_ids.extend([org_a, org_b])

        queue = _RecordingScanQueue()
        app_b = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=admin_b,
            scan_queue=queue,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            created = await client_b.post(
                f"/api/v1/orgs/{org_b}/scans",
                json={"domain_id": str(dom_b)},
            )
            assert created.status_code == 202
            scan_b_id = created.json()["id"]

        app_a = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=admin_a,
            scan_queue=queue,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            # IDOR via Org A URL with Org B's scan/domain UUID -> 404.
            assert (
                await client_a.get(f"/api/v1/orgs/{org_a}/scans/{scan_b_id}")
            ).status_code == 404
            assert (
                await client_a.post(f"/api/v1/orgs/{org_a}/scans/{scan_b_id}/cancel")
            ).status_code == 404
            assert (
                await client_a.get(f"/api/v1/orgs/{org_a}/scans/{scan_b_id}/findings")
            ).status_code == 404
            assert (
                await client_a.post(
                    f"/api/v1/orgs/{org_a}/scans",
                    json={"domain_id": str(dom_b)},
                )
            ).status_code == 404

            # Direct Org B path -> 403.
            assert (
                await client_a.get(f"/api/v1/orgs/{org_b}/scans/{scan_b_id}")
            ).status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_concurrent_scan_quota_enforced_for_free_plan(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(
            session_factory,
            plan_tier="free",
        )
        org_ids.append(org_id)
        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            first = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert first.status_code == 202

            second = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert second.status_code == 403
            assert second.headers["content-type"].startswith("application/problem+json")
            assert second.json()["type"] == "urn:secscan:error:quota-exceeded"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_monthly_scan_quota_enforced_for_free_plan(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(
            session_factory,
            plan_tier="free",
        )
        org_ids.append(org_id)

        # Seed 5 completed scans in the past 30 days (free plan max = 5/month).
        async with session_factory() as session:
            for _ in range(5):
                session.add(
                    ScanJob(
                        organization_id=org_id,
                        domain_id=domain_id,
                        trigger_type="manual",
                        status="completed",
                        completed_at=datetime.now(UTC),
                    )
                )
            await session.commit()

        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            sixth = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
        assert sixth.status_code == 403
        assert sixth.json()["type"] == "urn:secscan:error:quota-exceeded"
        assert queue.enqueued == []
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_cancel_active_scan_succeeds_and_terminal_scan_returns_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert created.status_code == 202
            scan_id = created.json()["id"]

            cancelled = await client.post(f"/api/v1/orgs/{org_id}/scans/{scan_id}/cancel")
            assert cancelled.status_code == 200
            assert cancelled.json()["status"] == "cancelled"
            assert cancelled.json()["completed_at"] is not None

            # Cancelling again (terminal state) MUST return 409 Conflict.
            conflict = await client.post(f"/api/v1/orgs/{org_id}/scans/{scan_id}/cancel")
            assert conflict.status_code == 409
            assert conflict.headers["content-type"].startswith("application/problem+json")
            assert conflict.json()["type"] == "urn:secscan:error:scan-state-conflict"

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "scan.cancelled",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_queue_enqueue_failure_marks_job_failed_and_returns_503(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        failing_queue = _RecordingScanQueue(fail_with=ConnectionError("Redis offline"))
        app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=user_id,
            scan_queue=failing_queue,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
        assert resp.status_code == 503
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert resp.json()["type"] == "urn:secscan:error:service-unavailable"

        async with session_factory() as session:
            jobs = (
                await session.execute(select(ScanJob).where(ScanJob.organization_id == org_id))
            ).scalars().all()
            assert len(jobs) == 1
            assert jobs[0].status == "failed"
            assert jobs[0].error_code == "QUEUE_ENQUEUE_FAILED"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_list_scans_pagination_domain_filter_and_findings_ordering(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, dom1_id = await _seed_org_member_domain(session_factory, plan_tier="pro")
        org_ids.append(org_id)
        now = datetime.now(UTC)

        async with session_factory() as session:
            dom2 = Domain(
                organization_id=org_id,
                hostname=f"scan2-{uuid.uuid4().hex[:8]}.example.com",
                verification_token=f"secscan-verify={'e' * 64}",
                is_verified=True,
                verified_at=now,
                verification_expires_at=now + timedelta(days=90),
            )
            session.add(dom2)
            await session.flush()
            dom2_id = dom2.id

            # Seed 3 scans across 2 domains with distinct created_at timestamps.
            jobs = [
                ScanJob(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    trigger_type="manual",
                    status="completed",
                    created_at=now - timedelta(minutes=30),
                ),
                ScanJob(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    trigger_type="scheduled",
                    status="completed",
                    created_at=now - timedelta(minutes=20),
                ),
                ScanJob(
                    organization_id=org_id,
                    domain_id=dom2_id,
                    trigger_type="manual",
                    status="completed",
                    created_at=now - timedelta(minutes=10),
                ),
            ]
            session.add_all(jobs)
            await session.flush()
            target_scan_id = jobs[1].id

            # Seed findings out of severity order to verify priority sorting + filtering.
            findings = [
                Finding(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    first_scan_id=target_scan_id,
                    last_scan_id=target_scan_id,
                    fingerprint="1" * 64,
                    plugin_id="passive_http_hygiene",
                    title="Info Issue",
                    severity="info",
                    status="open",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    first_scan_id=target_scan_id,
                    last_scan_id=target_scan_id,
                    fingerprint="2" * 64,
                    plugin_id="passive_http_hygiene",
                    title="High Issue",
                    severity="high",
                    status="open",
                    cvss_score=Decimal("7.5"),
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    first_scan_id=target_scan_id,
                    last_scan_id=target_scan_id,
                    fingerprint="3" * 64,
                    plugin_id="passive_http_hygiene",
                    title="Critical Issue",
                    severity="critical",
                    status="fixed",
                    cvss_score=Decimal("9.8"),
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    first_scan_id=target_scan_id,
                    last_scan_id=target_scan_id,
                    fingerprint="4" * 64,
                    plugin_id="passive_http_hygiene",
                    title="Medium Issue",
                    severity="medium",
                    status="open",
                ),
                Finding(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    first_scan_id=target_scan_id,
                    last_scan_id=target_scan_id,
                    fingerprint="5" * 64,
                    plugin_id="passive_http_hygiene",
                    title="Low Issue",
                    severity="low",
                    status="open",
                ),
            ]
            session.add_all(findings)
            session.add(
                Asset(
                    organization_id=org_id,
                    domain_id=dom1_id,
                    asset_type="http_service",
                    value="https://asset.example.com",
                )
            )
            await session.commit()

        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Cursor pagination over all 3 scans (limit=2 then cursor).
            p1 = await client.get(f"/api/v1/orgs/{org_id}/scans", params={"limit": 2})
            assert p1.status_code == 200
            p1_body = p1.json()
            assert len(p1_body["items"]) == 2
            assert p1_body["next_cursor"] is not None

            p2 = await client.get(
                f"/api/v1/orgs/{org_id}/scans",
                params={"limit": 2, "cursor": p1_body["next_cursor"]},
            )
            assert p2.status_code == 200
            p2_body = p2.json()
            assert len(p2_body["items"]) == 1
            assert p2_body["next_cursor"] is None

            # Domain filter returns only dom2's single scan.
            filtered = await client.get(
                f"/api/v1/orgs/{org_id}/scans",
                params={"domain_id": str(dom2_id)},
            )
            assert filtered.status_code == 200
            assert len(filtered.json()["items"]) == 1
            assert filtered.json()["items"][0]["domain_id"] == str(dom2_id)

            # Findings ordering: critical > high > medium > low > info.
            all_f = await client.get(f"/api/v1/orgs/{org_id}/scans/{target_scan_id}/findings")
            assert all_f.status_code == 200
            severities = [item["severity"] for item in all_f.json()["items"]]
            assert severities == ["critical", "high", "medium", "low", "info"]

            # Findings filtered by severity + status.
            only_open_high = await client.get(
                f"/api/v1/orgs/{org_id}/scans/{target_scan_id}/findings",
                params={"severity": "high", "status": "open"},
            )
            assert only_open_high.status_code == 200
            assert len(only_open_high.json()["items"]) == 1
            assert only_open_high.json()["items"][0]["title"] == "High Issue"

        async with session_factory() as session:
            assets = await scan_repo.list_assets_for_domain(session, org_id, dom1_id)
            assert len(assets) == 1
            assert assets[0].value == "https://asset.example.com"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_get_and_cancel_missing_scan_return_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, _ = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=user_id,
            scan_queue=_RecordingScanQueue(),
        )
        missing_id = uuid.uuid4()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            assert (
                await client.get(f"/api/v1/orgs/{org_id}/scans/{missing_id}")
            ).status_code == 404
            assert (
                await client.post(f"/api/v1/orgs/{org_id}/scans/{missing_id}/cancel")
            ).status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_cancel_running_scan_transitions_to_cancelled(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        async with session_factory() as session:
            job = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="running",
                started_at=datetime.now(UTC),
            )
            session.add(job)
            await session.commit()
            scan_id = job.id

        app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=user_id,
            scan_queue=_RecordingScanQueue(),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(f"/api/v1/orgs/{org_id}/scans/{scan_id}/cancel")
        assert resp.status_code == 200
        assert resp.json()["status"] == "cancelled"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize("terminal_status", ["completed", "partial", "failed"])
async def test_cancel_terminal_scan_statuses_return_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    terminal_status: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(session_factory)
        org_ids.append(org_id)
        async with session_factory() as session:
            job = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status=terminal_status,
                completed_at=datetime.now(UTC),
            )
            session.add(job)
            await session.commit()
            scan_id = job.id

        app = _build_scans_app(
            db_engine,
            session_factory,
            actor_user_id=user_id,
            scan_queue=_RecordingScanQueue(),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(f"/api/v1/orgs/{org_id}/scans/{scan_id}/cancel")
        assert resp.status_code == 409
        assert resp.json()["type"] == "urn:secscan:error:scan-state-conflict"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_starter_plan_allows_two_concurrent_scans_and_blocks_third(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, user_id, domain_id = await _seed_org_member_domain(
            session_factory,
            plan_tier="starter",
        )
        org_ids.append(org_id)
        queue = _RecordingScanQueue()
        app = _build_scans_app(db_engine, session_factory, actor_user_id=user_id, scan_queue=queue)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            assert (
                await client.post(
                    f"/api/v1/orgs/{org_id}/scans",
                    json={"domain_id": str(domain_id)},
                )
            ).status_code == 202
            assert (
                await client.post(
                    f"/api/v1/orgs/{org_id}/scans",
                    json={"domain_id": str(domain_id)},
                )
            ).status_code == 202
            third = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                json={"domain_id": str(domain_id)},
            )
            assert third.status_code == 403
            assert third.json()["type"] == "urn:secscan:error:quota-exceeded"
        assert len(queue.enqueued) == 2
    finally:
        await _cleanup_orgs(session_factory, org_ids)
