"""Build #25 Pillar 4 Red-Team: API Concurrency & Race-Condition Attacks."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, func, select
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
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import Domain, Organization, OrganizationMember, ScanJob

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _CountingScanQueue:
    def __init__(self) -> None:
        self.enqueued: list[uuid.UUID] = []

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, domain_id, queue_name)
        self.enqueued.append(scan_job_id)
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


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
    queue: _CountingScanQueue,
) -> FastAPI:
    base = get_settings()
    settings = Settings(
        env="development",
        app_name="SecScan-Concurrency",
        log_level="WARNING",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
    )
    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_scan_queue] = lambda: queue
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def test_redteam_concurrent_member_add_enforces_strict_seat_cap(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """5 concurrent POST /members on a 2-seat org (1 owner already present) -> max 1 succeeds."""
    owner_id = uuid.uuid4()
    slug = f"seat-race-{uuid.uuid4().hex[:8]}"
    async with session_factory() as session:
        # starter plan has max_seats = 2 in PLAN_CATALOG
        org = Organization(name="Seat Race Org", slug=slug, plan_tier="starter")
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"))
        await session.commit()
        org_id = org.id

    try:
        queue = _CountingScanQueue()
        app = _build_app(db_engine, session_factory, actor_user_id=owner_id, queue=queue)

        async def _attempt_add() -> int:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.post(
                    f"/api/v1/orgs/{org_id}/members",
                    json={"user_id": str(uuid.uuid4()), "role": "viewer"},
                )
                return resp.status_code

        statuses = await asyncio.gather(*(_attempt_add() for _ in range(5)))
        assert statuses.count(201) == 1
        assert all(code in {201, 402, 403, 409} for code in statuses)

        async with session_factory() as session:
            total_members = int(
                (
                    await session.execute(
                        select(func.count(OrganizationMember.id)).where(
                            OrganizationMember.organization_id == org_id
                        )
                    )
                ).scalar_one()
            )
        assert total_members == 2
    finally:
        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()


async def test_redteam_concurrent_scan_trigger_with_same_idempotency_key_creates_one_job(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """5 concurrent POST /domains/{id}/scans with same Idempotency-Key -> exactly 1 scan_job."""
    owner_id = uuid.uuid4()
    slug = f"idem-race-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        # pro plan allows 5 concurrent scans — proving deduplication comes from Idempotency-Key!
        org = Organization(
            name="Idem Race Org",
            slug=slug,
            plan_tier="pro",
            max_domains=10,
            max_scans_per_month=300,
        )
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"))
        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.com",
            verification_token=f"secscan-verify={'7' * 64}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
        )
        session.add(domain)
        await session.commit()
        org_id = org.id
        domain_id = domain.id

    try:
        queue = _CountingScanQueue()
        app = _build_app(db_engine, session_factory, actor_user_id=owner_id, queue=queue)
        idem_key = f"ci-run-{uuid.uuid4().hex}"

        async def _trigger_once() -> tuple[int, str | None]:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.post(
                    f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                    headers={"Idempotency-Key": idem_key},
                )
                job_id = resp.json().get("id") if resp.status_code == 202 else None
                return (resp.status_code, job_id)

        results = await asyncio.gather(*(_trigger_once() for _ in range(5)))
        assert all(code == 202 for code, _ in results)
        returned_ids = {job_id for _, job_id in results}
        assert len(returned_ids) == 1
        assert len(queue.enqueued) == 1

        async with session_factory() as session:
            db_count = int(
                (
                    await session.execute(
                        select(func.count(ScanJob.id)).where(
                            ScanJob.organization_id == org_id,
                            ScanJob.domain_id == domain_id,
                        )
                    )
                ).scalar_one()
            )
        assert db_count == 1
    finally:
        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()
