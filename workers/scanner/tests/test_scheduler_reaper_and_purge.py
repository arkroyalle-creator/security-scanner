"""Integration tests for worker heartbeat, domain locks, reaper, scheduler, and INV-11 purge."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from redis.asyncio import Redis
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.db import (
    ai_triage_cache_table,
    create_worker_engine,
    create_worker_session_factory,
    domains_table,
    findings_table,
    org_purge_jobs_table,
    organizations_table,
    scan_jobs_table,
)
from scanner_worker.maintenance import (
    _sweep_redis_patterns,
    acquire_domain_lock,
    domain_lock_key,
    enqueue_due_scans,
    reap_stale_scan_jobs,
    release_domain_lock,
    run_org_purge_job,
)
from scanner_worker.reporting import LocalFileReportStorage
from scanner_worker.worker import WorkerSettings, build_default_plugins, run_scan_job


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
        yield client
    finally:
        await client.aclose()


async def _insert_org_and_domain(
    session: AsyncSession,
    *,
    hostname: str = "mock-target",
    is_verified: bool = True,
    expires_at: datetime | None = None,
    scan_cadence: str = "weekly",
    next_scan_at: datetime | None = None,
) -> tuple[uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    now = datetime.now(UTC)
    resolved_exp = expires_at if expires_at is not None else now + timedelta(days=90)

    await session.execute(
        text(
            "INSERT INTO organizations (id, name, slug, report_language) "
            "VALUES (:id, :name, :slug, 'en')"
        ),
        {"id": org_id, "name": "Maint Org", "slug": f"maint-{org_id.hex[:10]}"},
    )
    await session.execute(
        text(
            "INSERT INTO domains (id, organization_id, hostname, verification_token, "
            "is_verified, verified_at, verification_expires_at, scan_cadence, next_scan_at) "
            "VALUES (:id, :org_id, :host, :tok, :ver, :now, :exp, :cadence, :next_scan)"
        ),
        {
            "id": domain_id,
            "org_id": org_id,
            "host": hostname,
            "tok": f"secscan-verify={'7' * 64}",
            "ver": is_verified,
            "now": now if is_verified else None,
            "exp": resolved_exp if is_verified else None,
            "cadence": scan_cadence,
            "next_scan": next_scan_at,
        },
    )
    return (org_id, domain_id)


# ---------------------------------------------------------------------------
# 1. Domain Mutual-Exclusion Lock & Worker Heartbeat
# ---------------------------------------------------------------------------


async def test_domain_lock_mutual_exclusion_and_safe_owner_release(live_redis: Redis) -> None:
    dom_id = uuid.uuid4()
    try:
        assert await acquire_domain_lock(live_redis, domain_id=dom_id, owner_id="job-1") is True
        assert await acquire_domain_lock(live_redis, domain_id=dom_id, owner_id="job-2") is False

        # Wrong owner ID MUST NOT release job-1's lock.
        await release_domain_lock(live_redis, domain_id=dom_id, owner_id="job-2")
        assert await live_redis.get(domain_lock_key(dom_id)) == "job-1"

        # Matching owner ID releases cleanly.
        await release_domain_lock(live_redis, domain_id=dom_id, owner_id="job-1")
        assert await live_redis.get(domain_lock_key(dom_id)) is None
    finally:
        await live_redis.delete(domain_lock_key(dom_id))


async def test_run_scan_job_respects_domain_lock_and_updates_attempt_and_heartbeat(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    tmp_path: Path,
) -> None:
    settings = get_worker_settings()
    org_id: uuid.UUID | None = None
    dom_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, dom_id = await _insert_org_and_domain(session, hostname="mock-target")
            scan_id = uuid.uuid4()
            await session.execute(
                text(
                    "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                    "VALUES (:id, :org_id, :dom_id, 'manual', 'queued')"
                ),
                {"id": scan_id, "org_id": org_id, "dom_id": dom_id},
            )
            await session.commit()

        # Pre-hold lock -> run_scan_job exits cleanly with status="locked".
        await acquire_domain_lock(live_redis, domain_id=dom_id, owner_id="other-worker")
        contended = await run_scan_job(
            {
                "settings": settings,
                "session_factory": session_factory,
                "redis_client": live_redis,
                "report_storage": LocalFileReportStorage(tmp_path),
                "plugins": build_default_plugins(),
            },
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(dom_id),
        )
        assert contended == {"status": "locked"}

        # Release lock -> normal run increments attempt_count, stamps heartbeat, and releases lock.
        await release_domain_lock(live_redis, domain_id=dom_id, owner_id="other-worker")
        outcome = await run_scan_job(
            {
                "settings": settings,
                "session_factory": session_factory,
                "redis_client": live_redis,
                "report_storage": LocalFileReportStorage(tmp_path),
                "plugins": build_default_plugins(),
            },
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(dom_id),
        )
        assert outcome["status"] == "completed"
        assert await live_redis.get(domain_lock_key(dom_id)) is None

        async with session_factory() as session:
            row = (
                await session.execute(
                    select(
                        scan_jobs_table.c.attempt_count,
                        scan_jobs_table.c.heartbeat_at,
                    ).where(scan_jobs_table.c.id == scan_id)
                )
            ).one()
            assert row.attempt_count == 1
            assert row.heartbeat_at is not None
    finally:
        if dom_id is not None:
            await live_redis.delete(domain_lock_key(dom_id))
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


# ---------------------------------------------------------------------------
# 2. Stale-Job Reaper (reap_stale_scan_jobs)
# ---------------------------------------------------------------------------


async def test_reap_stale_scan_jobs_requeues_attempt_1_fails_attempt_2_and_skips_fresh(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_id: uuid.UUID | None = None
    dom_ids: list[uuid.UUID] = []
    requeued_calls: list[tuple[uuid.UUID, str | None]] = []

    async def _record_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        requeued_calls.append((scan_job_id, arq_job_id))

    try:
        now = datetime.now(UTC)
        stale_ts = now - timedelta(minutes=10)
        fresh_ts = now - timedelta(seconds=30)

        async with session_factory() as session:
            org_id, d1 = await _insert_org_and_domain(session, hostname="reap1.example.com")
            d2 = uuid.uuid4()
            d3 = uuid.uuid4()
            d4 = uuid.uuid4()
            dom_ids.extend([d1, d2, d3, d4])
            for idx, did in enumerate((d2, d3, d4), start=2):
                await session.execute(
                    text(
                        "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                        "is_verified) VALUES (:id, :org_id, :host, :tok, TRUE)"
                    ),
                    {
                        "id": did,
                        "org_id": org_id,
                        "host": f"reap{idx}.example.com",
                        "tok": f"secscan-verify={'8' * 64}",
                    },
                )

            j_requeue = uuid.uuid4()
            j_fail = uuid.uuid4()
            j_fresh = uuid.uuid4()
            j_null_hb = uuid.uuid4()

            await session.execute(
                scan_jobs_table.insert().values([
                    {
                        "id": j_requeue,
                        "organization_id": org_id,
                        "domain_id": d1,
                        "trigger_type": "manual",
                        "status": "running",
                        "findings_summary": {},
                        "started_at": stale_ts,
                        "heartbeat_at": stale_ts,
                        "attempt_count": 1,
                        "created_at": stale_ts,
                        "updated_at": stale_ts,
                    },
                    {
                        "id": j_fail,
                        "organization_id": org_id,
                        "domain_id": d2,
                        "trigger_type": "manual",
                        "status": "running",
                        "findings_summary": {},
                        "started_at": stale_ts,
                        "heartbeat_at": stale_ts,
                        "attempt_count": 2,
                        "created_at": stale_ts,
                        "updated_at": stale_ts,
                    },
                    {
                        "id": j_fresh,
                        "organization_id": org_id,
                        "domain_id": d3,
                        "trigger_type": "manual",
                        "status": "running",
                        "findings_summary": {},
                        "started_at": fresh_ts,
                        "heartbeat_at": fresh_ts,
                        "attempt_count": 1,
                        "created_at": fresh_ts,
                        "updated_at": fresh_ts,
                    },
                    {
                        "id": j_null_hb,
                        "organization_id": org_id,
                        "domain_id": d4,
                        "trigger_type": "manual",
                        "status": "running",
                        "findings_summary": {},
                        "started_at": stale_ts,
                        "heartbeat_at": None,
                        "attempt_count": 1,
                        "created_at": stale_ts,
                        "updated_at": stale_ts,
                    },
                ])
            )
            await session.commit()

        await acquire_domain_lock(live_redis, domain_id=d1, owner_id=str(j_requeue))
        await acquire_domain_lock(live_redis, domain_id=d2, owner_id=str(j_fail))
        await acquire_domain_lock(live_redis, domain_id=d3, owner_id=str(j_fresh))

        stats = await reap_stale_scan_jobs({
            "session_factory": session_factory,
            "redis_client": live_redis,
            "enqueue_scan_job": _record_enqueue,
        })

        assert stats == {"requeued": 2, "failed": 1}
        assert {job_id for job_id, _ in requeued_calls} == {j_requeue, j_null_hb}

        # Locks released for stale jobs, preserved for fresh running job.
        assert await live_redis.get(domain_lock_key(d1)) is None
        assert await live_redis.get(domain_lock_key(d2)) is None
        assert await live_redis.get(domain_lock_key(d3)) == str(j_fresh)

        async with session_factory() as session:
            rows = {
                row.id: row
                for row in (
                    await session.execute(
                        select(
                            scan_jobs_table.c.id,
                            scan_jobs_table.c.status,
                            scan_jobs_table.c.heartbeat_at,
                            scan_jobs_table.c.error_code,
                            scan_jobs_table.c.completed_at,
                        ).where(
                            scan_jobs_table.c.id.in_([j_requeue, j_fail, j_fresh, j_null_hb])
                        )
                    )
                ).all()
            }

        assert rows[j_requeue].status == "queued"
        assert rows[j_requeue].heartbeat_at is None
        assert rows[j_null_hb].status == "queued"
        assert rows[j_fail].status == "failed"
        assert rows[j_fail].error_code == "WORKER_HEARTBEAT_TIMEOUT"
        assert rows[j_fail].completed_at is not None
        assert rows[j_fresh].status == "running"
    finally:
        for did in dom_ids:
            await live_redis.delete(domain_lock_key(did))
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


# ---------------------------------------------------------------------------
# 3. Recurring Scan Scheduler & Coalescing (enqueue_due_scans — §7.2)
# ---------------------------------------------------------------------------


async def test_enqueue_due_scans_advances_cadence_skips_ineligible_and_coalesces(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None
    enqueued: list[tuple[uuid.UUID, uuid.UUID]] = []

    async def _record_enqueue(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        enqueued.append((scan_job_id, domain_id))

    try:
        now = datetime.now(UTC)
        past_due = now - timedelta(minutes=15)
        future_due = now + timedelta(days=2)

        async with session_factory() as session:
            org_id, d_weekly = await _insert_org_and_domain(
                session,
                hostname="weekly.example.com",
                is_verified=True,
                scan_cadence="weekly",
                next_scan_at=past_due,
            )
            d_daily = uuid.uuid4()
            d_manual = uuid.uuid4()
            d_unverified = uuid.uuid4()
            d_expired = uuid.uuid4()
            d_future = uuid.uuid4()
            d_active = uuid.uuid4()

            exp_30d = now + timedelta(days=30)
            extra_domains = [
                (d_daily, "daily.example.com", True, exp_30d, "daily", past_due),
                (d_manual, "manual.example.com", True, exp_30d, "manual", past_due),
                (d_unverified, "unver.example.com", False, None, "weekly", past_due),
                (
                    d_expired,
                    "expired.example.com",
                    True,
                    now - timedelta(days=1),
                    "weekly",
                    past_due,
                ),
                (d_future, "future.example.com", True, exp_30d, "weekly", future_due),
                (d_active, "active.example.com", True, exp_30d, "daily", past_due),
            ]
            for did, host, ver, exp, cad, nxt in extra_domains:
                await session.execute(
                    text(
                        "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                        "is_verified, verification_expires_at, scan_cadence, next_scan_at) "
                        "VALUES (:id, :org_id, :host, :tok, :ver, :exp, :cad, :nxt)"
                    ),
                    {
                        "id": did,
                        "org_id": org_id,
                        "host": host,
                        "tok": f"secscan-verify={'6' * 64}",
                        "ver": ver,
                        "exp": exp,
                        "cad": cad,
                        "nxt": nxt,
                    },
                )

            # Seed an active queued scan on d_active to verify §7.2 coalescing.
            await session.execute(
                text(
                    "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                    "VALUES (:id, :org_id, :dom_id, 'manual', 'queued')"
                ),
                {"id": uuid.uuid4(), "org_id": org_id, "dom_id": d_active},
            )
            await session.commit()

        stats = await enqueue_due_scans({
            "session_factory": session_factory,
            "enqueue_scan_job": _record_enqueue,
        })

        assert stats == {"enqueued": 2, "coalesced_skipped": 1}
        assert {dom_id for _, dom_id in enqueued} == {d_weekly, d_daily}

        async with session_factory() as session:
            next_weekly = await session.scalar(
                select(domains_table.c.next_scan_at).where(domains_table.c.id == d_weekly)
            )
            next_daily = await session.scalar(
                select(domains_table.c.next_scan_at).where(domains_table.c.id == d_daily)
            )
            scheduled_count = await session.scalar(
                select(func.count(scan_jobs_table.c.id)).where(
                    scan_jobs_table.c.organization_id == org_id,
                    scan_jobs_table.c.trigger_type == "scheduled",
                )
            )

        assert scheduled_count == 2
        assert next_weekly is not None and next_weekly > now + timedelta(days=6)
        assert next_daily is not None and now + timedelta(hours=23) < next_daily < now + timedelta(
            days=2
        )
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


# ---------------------------------------------------------------------------
# 4. Deterministic 5-Step Org Purge Executor (run_org_purge_job — INV-11)
# ---------------------------------------------------------------------------


async def test_run_org_purge_job_erases_pg_disk_redis_and_org_ai_cache_idempotently(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    tmp_path: Path,
) -> None:
    purge_id = uuid.uuid4()
    org_cache_key = f"v1:org-purge-test-{uuid.uuid4().hex}"
    shared_cache_key = f"v1:shared-keep-test-{uuid.uuid4().hex}"
    org_id: uuid.UUID | None = None

    try:
        now = datetime.now(UTC)
        storage = LocalFileReportStorage(tmp_path)

        async with session_factory() as session:
            org_id, dom_id = await _insert_org_and_domain(session, hostname="purge.example.com")
            scan_id = uuid.uuid4()
            await session.execute(
                text(
                    "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                    "VALUES (:id, :org_id, :dom_id, 'manual', 'completed')"
                ),
                {"id": scan_id, "org_id": org_id, "dom_id": dom_id},
            )
            await session.execute(
                text(
                    "INSERT INTO findings (id, organization_id, domain_id, fingerprint, "
                    "plugin_id, title, severity, status, evidence) "
                    "VALUES (:id, :org_id, :dom_id, :fp, 'passive_http_hygiene', "
                    "'Test Finding', 'high', 'open', '{}'::jsonb)"
                ),
                {
                    "id": uuid.uuid4(),
                    "org_id": org_id,
                    "dom_id": dom_id,
                    "fp": "f" * 64,
                },
            )
            await session.execute(
                ai_triage_cache_table.insert().values([
                    {
                        "cache_key": org_cache_key,
                        "template_id": "test:org",
                        "normalized_hash": "1" * 64,
                        "model_name": "test-model",
                        "response_json": {"origin_org_id": str(org_id)},
                        "hit_count": 1,
                        "created_at": now,
                        "expires_at": now + timedelta(days=1),
                    },
                    {
                        "cache_key": shared_cache_key,
                        "template_id": "test:shared",
                        "normalized_hash": "2" * 64,
                        "model_name": "test-model",
                        "response_json": {"shared": True},
                        "hit_count": 1,
                        "created_at": now,
                        "expires_at": now + timedelta(days=1),
                    },
                ])
            )
            await session.execute(
                org_purge_jobs_table.insert().values(
                    id=purge_id,
                    organization_id=org_id,
                    requested_by=uuid.uuid4(),
                    state="requested",
                    steps_completed={},
                    idempotency_key=f"purge:{org_id}",
                    created_at=now,
                )
            )
            await session.commit()

        # Seed PDF report artifact on disk & tenant Redis keys.
        storage.save_pdf(
            organization_id=org_id,
            scan_job_id=scan_id,
            pdf_bytes=b"%PDF-1.4\n%%EOF\n",
        )
        assert (tmp_path / str(org_id)).is_dir()

        quota_key = f"quota:org:{org_id}:monthly"
        rl_key = f"ratelimit:org:{org_id}:api"
        await live_redis.set(quota_key, "5", ex=300)
        await live_redis.set(rl_key, "2", ex=300)

        # Execute deterministic 5-step purge.
        ctx = {
            "session_factory": session_factory,
            "redis_client": live_redis,
            "report_storage": storage,
        }
        result = await run_org_purge_job(
            ctx,
            purge_job_id=str(purge_id),
            organization_id=str(org_id),
        )
        assert result["status"] == "completed"
        assert result["steps_completed"]["db_cascade"] == {"done": True, "residual_rows": 0}
        assert result["steps_completed"]["bucket_cleanup"] == {"done": True, "deleted_files": 1}
        assert result["steps_completed"]["redis_sweep"] == {"done": True, "deleted_keys": 2}
        assert result["steps_completed"]["ai_cache_purge"] == {"done": True, "deleted_entries": 1}

        # Verify multi-store erasure completely succeeded.
        assert not (tmp_path / str(org_id)).exists()
        assert await live_redis.get(quota_key) is None
        assert await live_redis.get(rl_key) is None

        async with session_factory() as session:
            assert (
                await session.scalar(
                    select(func.count(organizations_table.c.id)).where(
                        organizations_table.c.id == org_id
                    )
                )
                == 0
            )
            assert (
                await session.scalar(
                    select(func.count(domains_table.c.id)).where(
                        domains_table.c.organization_id == org_id
                    )
                )
                == 0
            )
            assert (
                await session.scalar(
                    select(func.count(findings_table.c.id)).where(
                        findings_table.c.organization_id == org_id
                    )
                )
                == 0
            )
            assert (
                await session.scalar(
                    select(func.count(ai_triage_cache_table.c.cache_key)).where(
                        ai_triage_cache_table.c.cache_key == org_cache_key
                    )
                )
                == 0
            )
            assert (
                await session.scalar(
                    select(func.count(ai_triage_cache_table.c.cache_key)).where(
                        ai_triage_cache_table.c.cache_key == shared_cache_key
                    )
                )
                == 1
            )

            purge_row = (
                await session.execute(
                    select(
                        org_purge_jobs_table.c.organization_id,
                        org_purge_jobs_table.c.state,
                        org_purge_jobs_table.c.steps_completed,
                        org_purge_jobs_table.c.error_detail,
                        org_purge_jobs_table.c.completed_at,
                    ).where(org_purge_jobs_table.c.id == purge_id)
                )
            ).one()
            assert purge_row.organization_id is None
            assert purge_row.state == "completed"
            assert purge_row.completed_at is not None
            assert str(org_id) not in str(purge_row.steps_completed)
            assert purge_row.error_detail is None

        # Re-running an already completed purge job is cleanly idempotent.
        rerun = await run_org_purge_job(
            ctx,
            purge_job_id=str(purge_id),
            organization_id=str(org_id),
        )
        assert rerun["status"] == "completed"
    finally:
        async with session_factory() as cleanup:
            await cleanup.execute(
                delete(org_purge_jobs_table).where(org_purge_jobs_table.c.id == purge_id)
            )
            await cleanup.execute(
                delete(ai_triage_cache_table).where(
                    ai_triage_cache_table.c.cache_key.in_([org_cache_key, shared_cache_key])
                )
            )
            if org_id is not None:
                await cleanup.execute(
                    delete(organizations_table).where(organizations_table.c.id == org_id)
                )
            await cleanup.commit()


def test_local_file_report_storage_delete_org_reports_idempotent_when_missing(
    tmp_path: Path,
) -> None:
    storage = LocalFileReportStorage(tmp_path)
    assert storage.delete_org_reports(uuid.uuid4()) == 0


def test_local_file_report_storage_delete_org_reports_removes_multiple_pdfs(
    tmp_path: Path,
) -> None:
    storage = LocalFileReportStorage(tmp_path)
    org_id = uuid.uuid4()
    other_org_id = uuid.uuid4()
    storage.save_pdf(organization_id=org_id, scan_job_id=uuid.uuid4(), pdf_bytes=b"%PDF-1.4\n1")
    storage.save_pdf(organization_id=org_id, scan_job_id=uuid.uuid4(), pdf_bytes=b"%PDF-1.4\n2")
    storage.save_pdf(
        organization_id=other_org_id,
        scan_job_id=uuid.uuid4(),
        pdf_bytes=b"%PDF-1.4\n3",
    )

    assert storage.delete_org_reports(org_id) == 2
    assert not (tmp_path / str(org_id)).exists()
    assert (tmp_path / str(other_org_id)).is_dir()


def test_worker_settings_registers_purge_function_and_cron_schedules() -> None:
    fn_names = [fn.__name__ for fn in WorkerSettings.functions]
    assert "run_scan_job" in fn_names
    assert "run_org_purge_job" in fn_names
    assert len(WorkerSettings.cron_jobs) == 2
    cron_coro_names = [job.coroutine.__name__ for job in WorkerSettings.cron_jobs]
    assert set(cron_coro_names) == {"reap_stale_scan_jobs", "dispatch_due_scheduled_scans"}


def test_domain_lock_key_format_and_none_redis_fallback() -> None:
    dom_id = uuid.uuid4()
    assert domain_lock_key(dom_id) == f"lock:domain:{dom_id}"


async def test_acquire_and_release_domain_lock_noop_when_redis_is_none() -> None:
    dom_id = uuid.uuid4()
    assert await acquire_domain_lock(None, domain_id=dom_id, owner_id="job-id") is True
    await release_domain_lock(None, domain_id=dom_id, owner_id="job-id")


async def test_run_org_purge_job_missing_id_returns_missing(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    tmp_path: Path,
) -> None:
    res = await run_org_purge_job(
        {
            "session_factory": session_factory,
            "redis_client": live_redis,
            "report_storage": LocalFileReportStorage(tmp_path),
        },
        purge_job_id=str(uuid.uuid4()),
        organization_id=str(uuid.uuid4()),
    )
    assert res == {"status": "missing"}


async def test_sweep_redis_patterns_preserves_other_tenant_keys(live_redis: Redis) -> None:
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()
    keys_a = [f"quota:org:{org_a}:a", f"ratelimit:org:{org_a}:b"]
    key_b = f"quota:org:{org_b}:keep"
    try:
        for k in (*keys_a, key_b):
            await live_redis.set(k, "1", ex=120)
        deleted = await _sweep_redis_patterns(
            live_redis,
            (f"quota:org:{org_a}:*", f"ratelimit:org:{org_a}:*"),
        )
        assert deleted == 2
        for k in keys_a:
            assert await live_redis.get(k) is None
        assert await live_redis.get(key_b) == "1"
    finally:
        await live_redis.delete(*keys_a, key_b)


async def test_run_org_purge_job_resumes_from_partial_steps(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    tmp_path: Path,
) -> None:
    purge_id = uuid.uuid4()
    org_id = uuid.uuid4()
    now = datetime.now(UTC)
    quota_key = f"quota:org:{org_id}:resume"

    try:
        async with session_factory() as session:
            # Simulate db_cascade & bucket_cleanup already completed on an earlier attempt.
            await session.execute(
                org_purge_jobs_table.insert().values(
                    id=purge_id,
                    organization_id=None,
                    requested_by=uuid.uuid4(),
                    state="bucket_cleanup",
                    steps_completed={
                        "db_cascade": {"done": True, "residual_rows": 0},
                        "bucket_cleanup": {"done": True, "deleted_files": 0},
                    },
                    idempotency_key=f"purge:resume:{org_id}",
                    started_at=now,
                    created_at=now,
                )
            )
            await session.commit()

        await live_redis.set(quota_key, "3", ex=120)
        res = await run_org_purge_job(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
                "report_storage": LocalFileReportStorage(tmp_path),
            },
            purge_job_id=str(purge_id),
            organization_id=str(org_id),
        )
        assert res["status"] == "completed"
        assert res["steps_completed"]["redis_sweep"] == {"done": True, "deleted_keys": 1}
        assert await live_redis.get(quota_key) is None
    finally:
        await live_redis.delete(quota_key)
        async with session_factory() as cleanup:
            await cleanup.execute(
                delete(org_purge_jobs_table).where(org_purge_jobs_table.c.id == purge_id)
            )
            await cleanup.commit()


async def test_reap_stale_scan_jobs_attempt_zero_requeues_with_retry_job_id(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_id: uuid.UUID | None = None
    recorded: list[tuple[uuid.UUID, str | None]] = []

    async def _rec(
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        arq_job_id: str | None,
    ) -> None:
        recorded.append((scan_job_id, arq_job_id))

    try:
        stale_ts = datetime.now(UTC) - timedelta(minutes=8)
        async with session_factory() as session:
            org_id, dom_id = await _insert_org_and_domain(session, hostname="att0.example.com")
            job_id = uuid.uuid4()
            await session.execute(
                scan_jobs_table.insert().values(
                    id=job_id,
                    organization_id=org_id,
                    domain_id=dom_id,
                    trigger_type="scheduled",
                    status="running",
                    findings_summary={},
                    started_at=stale_ts,
                    heartbeat_at=stale_ts,
                    attempt_count=0,
                    created_at=stale_ts,
                    updated_at=stale_ts,
                )
            )
            await session.commit()

        stats = await reap_stale_scan_jobs({
            "session_factory": session_factory,
            "redis_client": live_redis,
            "enqueue_scan_job": _rec,
        })
        assert stats["requeued"] >= 1
        assert (job_id, f"{job_id}:retry:0") in recorded
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


async def test_reap_stale_scan_jobs_returns_zeros_when_clean(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    stats = await reap_stale_scan_jobs({
        "session_factory": session_factory,
        "redis_client": live_redis,
    })
    assert stats == {"requeued": 0, "failed": 0}


async def test_enqueue_due_scans_returns_zeros_when_no_domains_due(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    stats = await enqueue_due_scans({"session_factory": session_factory})
    assert stats == {"enqueued": 0, "coalesced_skipped": 0}


@pytest.mark.parametrize("bad_cadence", ["manual"])
async def test_enqueue_due_scans_never_schedules_manual_domains(
    session_factory: async_sessionmaker[AsyncSession],
    bad_cadence: str,
) -> None:
    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id = await _insert_org_and_domain(
                session,
                hostname=f"{bad_cadence}-only.example.com",
                is_verified=True,
                scan_cadence=bad_cadence,
                next_scan_at=datetime.now(UTC) - timedelta(hours=1),
            )
            await session.commit()

        stats = await enqueue_due_scans({"session_factory": session_factory})
        assert stats["enqueued"] == 0
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()
