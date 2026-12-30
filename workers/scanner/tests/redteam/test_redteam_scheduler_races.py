"""Build #25 Pillar 4 Red-Team: Multi-Replica Scheduler Dispatch Concurrency Race."""

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    scan_jobs_table,
)
from scanner_worker.scheduler import SCHEDULER_LOCK_KEY, dispatch_due_scheduled_scans


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


@pytest.fixture
async def live_redis() -> AsyncIterator[Redis]:
    settings = get_worker_settings()
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        await client.delete(SCHEDULER_LOCK_KEY)
        yield client
    finally:
        await client.delete(SCHEDULER_LOCK_KEY)
        await client.aclose()


async def test_redteam_5_concurrent_scheduler_replicas_dispatch_exactly_once(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    """5 simultaneous scheduler ticks on one due verified domain -> exactly 1 DB scan + 1 job."""
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    now = datetime(2026, 9, 1, 6, 0, 0, tzinfo=UTC)
    past_due = now - timedelta(minutes=15)

    enqueued_jobs: list[uuid.UUID] = []

    async def _capture_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        dom_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        _ = (organization_id, dom_id, arq_job_id)
        enqueued_jobs.append(scan_job_id)

    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO organizations (id, name, slug, plan_tier, max_scans_per_month) "
                "VALUES (:id, :name, :slug, 'pro', 60)"
            ),
            {"id": org_id, "name": "Sched Race Org", "slug": f"srace-{org_id.hex[:8]}"},
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "is_verified, verified_at, verification_expires_at, scan_cadence, "
                "preferred_scan_hour_utc, next_scan_at) "
                "VALUES (:id, :org_id, :host, :tok, TRUE, :now, :exp, 'daily', 6, :due)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "host": f"race-{domain_id.hex[:8]}.example.com",
                "tok": f"secscan-verify={'c' * 64}",
                "now": now - timedelta(days=1),
                "exp": now + timedelta(days=60),
                "due": past_due,
            },
        )
        await session.commit()

    try:
        ctx = {
            "session_factory": session_factory,
            "redis_client": live_redis,
            "enqueue_scan_job": _capture_enqueue,
        }
        results = await asyncio.gather(
            *(dispatch_due_scheduled_scans(ctx, now=now) for _ in range(5))
        )

        total_dispatched = sum(r.dispatched for r in results)
        locked_out_count = sum(1 for r in results if r.locked_out)
        assert total_dispatched == 1
        assert locked_out_count >= 1
        assert len(enqueued_jobs) == 1

        async with session_factory() as session:
            db_scan_count = int(
                (
                    await session.execute(
                        select(func.count(scan_jobs_table.c.id)).where(
                            scan_jobs_table.c.organization_id == org_id,
                            scan_jobs_table.c.domain_id == domain_id,
                        )
                    )
                ).scalar_one()
            )
        assert db_scan_count == 1
    finally:
        async with session_factory() as session:
            await session.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
            await session.commit()
