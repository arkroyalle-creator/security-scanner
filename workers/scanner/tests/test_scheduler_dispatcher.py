"""Build #22 tests for continuous automated scheduler dispatcher (INV-01, §7.2, §7.3)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    domains_table,
    scan_jobs_table,
)
from scanner_worker.scheduler import (
    KEY_SCHEDULED_SCANS_DISPATCHED,
    SCHEDULER_LOCK_KEY,
    compute_next_scan_at,
    dispatch_due_scheduled_scans,
)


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


async def _create_org(
    session: AsyncSession,
    *,
    plan_tier: str = "pro",
    max_scans_per_month: int = 60,
    purge_requested_at: datetime | None = None,
) -> uuid.UUID:
    org_id = uuid.uuid4()
    await session.execute(
        text(
            "INSERT INTO organizations (id, name, slug, plan_tier, max_scans_per_month, "
            "purge_requested_at) "
            "VALUES (:id, :name, :slug, :tier, :cap, :purge_at)"
        ),
        {
            "id": org_id,
            "name": "Scheduler Test Org",
            "slug": f"sched-{org_id.hex[:10]}",
            "tier": plan_tier,
            "cap": max_scans_per_month,
            "purge_at": purge_requested_at,
        },
    )
    return org_id


async def _create_domain(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    hostname: str,
    is_verified: bool = True,
    verification_expires_at: datetime | None = None,
    scan_cadence: str = "daily",
    preferred_scan_hour_utc: int = 4,
    next_scan_at: datetime | None = None,
) -> uuid.UUID:
    domain_id = uuid.uuid4()
    await session.execute(
        text(
            "INSERT INTO domains (id, organization_id, hostname, verification_token, "
            "is_verified, verified_at, verification_expires_at, scan_cadence, "
            "preferred_scan_hour_utc, next_scan_at) "
            "VALUES (:id, :org_id, :host, :tok, :ver, :ver_at, :exp, :cad, :hr, :nxt)"
        ),
        {
            "id": domain_id,
            "org_id": org_id,
            "host": hostname,
            "tok": f"secscan-verify={'b' * 64}",
            "ver": is_verified,
            "ver_at": datetime.now(UTC) if is_verified else None,
            "exp": verification_expires_at,
            "cad": scan_cadence,
            "hr": preferred_scan_hour_utc,
            "nxt": next_scan_at,
        },
    )
    return domain_id


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        for org_id in org_ids:
            await session.execute(
                text("DELETE FROM organizations WHERE id = :id"),
                {"id": org_id},
            )
        await session.commit()


def test_compute_next_scan_at_cadence_slots() -> None:
    ref = datetime(2026, 6, 15, 10, 30, 0, tzinfo=UTC)
    assert compute_next_scan_at(ref, "manual", 4) is None
    assert compute_next_scan_at(ref, "daily", 4) == datetime(2026, 6, 16, 4, 0, 0, tzinfo=UTC)
    assert compute_next_scan_at(ref, "weekly", 6) == datetime(2026, 6, 22, 6, 0, 0, tzinfo=UTC)
    assert compute_next_scan_at(ref, "monthly", 2) == datetime(2026, 7, 15, 2, 0, 0, tzinfo=UTC)


async def test_scheduler_dispatches_daily_verified_domain_and_increments_metric(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_ids: list[uuid.UUID] = []
    enqueued: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID]] = []

    async def _capture_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        _ = arq_job_id
        enqueued.append((scan_job_id, organization_id, domain_id))

    now = datetime(2026, 7, 10, 8, 15, 0, tzinfo=UTC)
    past_due = now - timedelta(minutes=20)
    valid_expiry = now + timedelta(days=45)

    before_counter = int(await live_redis.get(KEY_SCHEDULED_SCANS_DISPATCHED) or 0)
    try:
        async with session_factory() as session:
            org_id = await _create_org(session, plan_tier="pro", max_scans_per_month=60)
            org_ids.append(org_id)
            daily_id = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"daily-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=valid_expiry,
                scan_cadence="daily",
                preferred_scan_hour_utc=5,
                next_scan_at=past_due,
            )
            # Manual domain with past next_scan_at MUST be ignored.
            manual_id = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"manual-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=valid_expiry,
                scan_cadence="manual",
                preferred_scan_hour_utc=5,
                next_scan_at=past_due,
            )
            await session.commit()

        stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
                "enqueue_scan_job": _capture_enqueue,
            },
            now=now,
        )

        assert stats.dispatched == 1
        assert stats.skipped_expired == 0
        assert stats.skipped_active == 0
        assert stats.skipped_quota == 0
        assert stats.locked_out is False
        assert stats.circuit_breaker_open is False
        assert len(enqueued) == 1
        scan_id, enq_org_id, enq_dom_id = enqueued[0]
        assert enq_org_id == org_id
        assert enq_dom_id == daily_id

        async with session_factory() as session:
            scan_row = (
                await session.execute(
                    select(
                        scan_jobs_table.c.trigger_type,
                        scan_jobs_table.c.status,
                    ).where(scan_jobs_table.c.id == scan_id)
                )
            ).one()
            assert scan_row.trigger_type == "scheduled"
            assert scan_row.status == "queued"

            updated_next = await session.scalar(
                select(domains_table.c.next_scan_at).where(domains_table.c.id == daily_id)
            )
            assert updated_next == datetime(2026, 7, 11, 5, 0, 0, tzinfo=UTC)

            manual_scans = await session.scalar(
                select(func.count(scan_jobs_table.c.id)).where(
                    scan_jobs_table.c.domain_id == manual_id
                )
            )
            assert int(manual_scans or 0) == 0

        after_counter = int(await live_redis.get(KEY_SCHEDULED_SCANS_DISPATCHED) or 0)
        assert after_counter == before_counter + 1
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_scheduler_skips_unverified_expired_and_active_overlap(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_ids: list[uuid.UUID] = []
    enqueued: list[uuid.UUID] = []

    async def _capture_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        _ = (scan_job_id, organization_id, arq_job_id)
        enqueued.append(domain_id)

    now = datetime(2026, 7, 10, 9, 0, 0, tzinfo=UTC)
    past_due = now - timedelta(minutes=10)
    valid_expiry = now + timedelta(days=30)

    try:
        async with session_factory() as session:
            org_id = await _create_org(session, plan_tier="pro", max_scans_per_month=60)
            org_ids.append(org_id)

            # 1. Unverified domain -> INV-01 skip
            await _create_domain(
                session,
                org_id=org_id,
                hostname=f"unver-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=False,
                verification_expires_at=valid_expiry,
                scan_cadence="daily",
                next_scan_at=past_due,
            )
            # 2. Expired verification -> INV-01 skip
            await _create_domain(
                session,
                org_id=org_id,
                hostname=f"expired-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=now - timedelta(seconds=1),
                scan_cadence="weekly",
                next_scan_at=past_due,
            )
            # 3. Active queued scan -> anti-overlap skip
            dom_queued = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"queued-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=valid_expiry,
                scan_cadence="daily",
                next_scan_at=past_due,
            )
            # 4. Active running scan -> anti-overlap skip
            dom_running = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"running-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=valid_expiry,
                scan_cadence="daily",
                next_scan_at=past_due,
            )
            await session.execute(
                text(
                    "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                    "VALUES (:id1, :org_id, :dom1, 'manual', 'queued'), "
                    "(:id2, :org_id, :dom2, 'manual', 'running')"
                ),
                {
                    "id1": uuid.uuid4(),
                    "id2": uuid.uuid4(),
                    "org_id": org_id,
                    "dom1": dom_queued,
                    "dom2": dom_running,
                },
            )
            await session.commit()

        stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
                "enqueue_scan_job": _capture_enqueue,
            },
            now=now,
        )

        assert stats.dispatched == 0
        assert stats.skipped_expired == 2
        assert stats.skipped_active == 2
        assert enqueued == []
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_scheduler_enforces_monthly_quota_and_advances_next_scan_at(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_ids: list[uuid.UUID] = []
    enqueued: list[uuid.UUID] = []

    async def _capture_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        _ = (scan_job_id, organization_id, arq_job_id)
        enqueued.append(domain_id)

    now = datetime(2026, 7, 15, 12, 0, 0, tzinfo=UTC)
    past_due = now - timedelta(minutes=15)

    try:
        async with session_factory() as session:
            # Free plan has monthly scan limit of 4.
            org_id = await _create_org(session, plan_tier="free", max_scans_per_month=4)
            org_ids.append(org_id)
            dom_id = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"quota-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=now + timedelta(days=30),
                scan_cadence="daily",
                preferred_scan_hour_utc=3,
                next_scan_at=past_due,
            )
            # Fill current UTC month with 4 completed scans.
            for day_offset in range(4):
                created = datetime(2026, 7, 1 + day_offset, 3, 0, 0, tzinfo=UTC)
                await session.execute(
                    text(
                        "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, "
                        "status, created_at, updated_at) "
                        "VALUES (:id, :org_id, :dom_id, 'scheduled', 'completed', :ts, :ts)"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "org_id": org_id,
                        "dom_id": dom_id,
                        "ts": created,
                    },
                )
            await session.commit()

        stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
                "enqueue_scan_job": _capture_enqueue,
            },
            now=now,
        )

        assert stats.dispatched == 0
        assert stats.skipped_quota == 1
        assert enqueued == []

        # next_scan_at MUST advance to avoid 5-minute hot-spin loops.
        async with session_factory() as session:
            advanced_next = await session.scalar(
                select(domains_table.c.next_scan_at).where(domains_table.c.id == dom_id)
            )
        assert advanced_next == datetime(2026, 7, 16, 3, 0, 0, tzinfo=UTC)
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_scheduler_respects_distributed_redis_lock_and_circuit_breaker(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_ids: list[uuid.UUID] = []
    enqueued: list[uuid.UUID] = []

    async def _capture_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        _ = (scan_job_id, organization_id, arq_job_id)
        enqueued.append(domain_id)

    now = datetime(2026, 7, 20, 10, 0, 0, tzinfo=UTC)
    past_due = now - timedelta(minutes=30)

    try:
        async with session_factory() as session:
            org_id = await _create_org(session, plan_tier="pro", max_scans_per_month=60)
            org_ids.append(org_id)
            dom_id = await _create_domain(
                session,
                org_id=org_id,
                hostname=f"guard-{uuid.uuid4().hex[:8]}.example.com",
                is_verified=True,
                verification_expires_at=now + timedelta(days=30),
                scan_cadence="daily",
                preferred_scan_hour_utc=6,
                next_scan_at=past_due,
            )
            await session.commit()

        # 1. Active Redis lock prevents concurrent double-dispatch.
        await live_redis.set(SCHEDULER_LOCK_KEY, "other-replica-token", ex=30)
        locked_stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
                "enqueue_scan_job": _capture_enqueue,
            },
            now=now,
        )
        assert locked_stats.locked_out is True
        assert locked_stats.dispatched == 0
        assert enqueued == []
        await live_redis.delete(SCHEDULER_LOCK_KEY)

        # 2. Tripped queue-flood circuit breaker pauses dispatch WITHOUT advancing next_scan_at.
        class _OverloadedRedisStub:
            def __init__(self) -> None:
                self.lock_holder: str | None = None

            async def set(
                self,
                key: str,
                val: str,
                *,
                nx: bool = False,
                ex: int = 55,
            ) -> bool:
                _ = (key, ex)
                if nx and self.lock_holder is not None:
                    return False
                self.lock_holder = val
                return True

            async def eval(self, script: str, numkeys: int, key: str, val: str) -> int:
                _ = (script, numkeys, key)
                if self.lock_holder == val:
                    self.lock_holder = None
                    return 1
                return 0

            async def type(self, key: str) -> str:
                return "zset" if key == "queue:fast" else "none"

            async def zcard(self, key: str) -> int:
                return 1500 if key == "queue:fast" else 0

        overloaded_redis: Any = _OverloadedRedisStub()
        breaker_stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": overloaded_redis,
                "max_queue_depth": 1000,
                "enqueue_scan_job": _capture_enqueue,
            },
            now=now,
        )
        assert breaker_stats.circuit_breaker_open is True
        assert breaker_stats.dispatched == 0
        assert enqueued == []
        assert overloaded_redis.lock_holder is None

        # Confirm next_scan_at was NOT modified while breaker was open.
        async with session_factory() as session:
            unchanged_next = await session.scalar(
                select(domains_table.c.next_scan_at).where(domains_table.c.id == dom_id)
            )
        assert unchanged_next == past_due
    finally:
        await _cleanup_orgs(session_factory, org_ids)
