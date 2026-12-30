"""ARQ cron scheduler, stale-job heartbeat reaper, and INV-11 org purge executor."""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scanner_worker.config import WorkerSettingsConfig, get_worker_settings
from scanner_worker.db import (
    ai_triage_cache_table,
    domains_table,
    findings_table,
    org_purge_jobs_table,
    organizations_table,
    scan_jobs_table,
)
from scanner_worker.logging import get_logger
from scanner_worker.reporting import (
    LocalFileReportStorage,
    ReportStorageBackend,
    ReportStorageProtocol,
    build_worker_report_storage,
)

logger = get_logger(__name__)

DOMAIN_LOCK_TTL_SECONDS = 900
STALE_HEARTBEAT_MINUTES = 5
MAX_SCAN_ATTEMPTS = 2

_LOCK_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""

EnqueueScanFn = Callable[[UUID, UUID, UUID, str | None], Awaitable[None]]


def domain_lock_key(domain_id: UUID | str) -> str:
    """Return Redis mutual-exclusion lock key for a target domain."""
    return f"lock:domain:{domain_id}"


async def acquire_domain_lock(
    redis_client: Redis | None,
    *,
    domain_id: UUID,
    owner_id: str,
    ttl_seconds: int = DOMAIN_LOCK_TTL_SECONDS,
) -> bool:
    """Acquire non-blocking Redis SET NX EX domain lock; returns True if acquired."""
    if redis_client is None:
        return True
    acquired = await redis_client.set(
        domain_lock_key(domain_id),
        owner_id,
        nx=True,
        ex=ttl_seconds,
    )
    return bool(acquired)


async def release_domain_lock(
    redis_client: Redis | None,
    *,
    domain_id: UUID,
    owner_id: str | None = None,
) -> None:
    """Release Redis domain lock safely (compare-and-del when owner_id is provided)."""
    if redis_client is None:
        return
    key = domain_lock_key(domain_id)
    if owner_id is None:
        await redis_client.delete(key)
        return
    await redis_client.eval(_LOCK_RELEASE_LUA, 1, key, owner_id)  # type: ignore[misc]


async def _default_enqueue_scan(
    ctx: dict[str, Any],
    *,
    scan_job_id: UUID,
    organization_id: UUID,
    domain_id: UUID,
    arq_job_id: str | None = None,
) -> None:
    custom: EnqueueScanFn | None = ctx.get("enqueue_scan_job")
    if custom is not None:
        await custom(scan_job_id, organization_id, domain_id, arq_job_id)
        return
    arq_pool = ctx.get("redis")
    if arq_pool is None:
        logger.warning("arq_pool_unavailable_for_enqueue", scan_job_id=str(scan_job_id))
        return
    await arq_pool.enqueue_job(
        "run_scan_job",
        scan_job_id=str(scan_job_id),
        organization_id=str(organization_id),
        domain_id=str(domain_id),
        _job_id=arq_job_id or str(scan_job_id),
        _queue_name="queue:fast",
    )


async def reap_stale_scan_jobs(ctx: dict[str, Any]) -> dict[str, int]:
    """Reclaim running scan jobs whose worker heartbeat expired (>5 min)."""
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    redis_client: Redis | None = ctx.get("redis_client")

    now_utc = datetime.now(UTC)
    cutoff = now_utc - timedelta(minutes=STALE_HEARTBEAT_MINUTES)

    requeued = 0
    failed = 0

    async with session_factory() as session:
        stale_rows = (
            await session.execute(
                select(
                    scan_jobs_table.c.id,
                    scan_jobs_table.c.organization_id,
                    scan_jobs_table.c.domain_id,
                    scan_jobs_table.c.attempt_count,
                ).where(
                    scan_jobs_table.c.status == "running",
                    or_(
                        and_(
                            scan_jobs_table.c.heartbeat_at.is_not(None),
                            scan_jobs_table.c.heartbeat_at < cutoff,
                        ),
                        and_(
                            scan_jobs_table.c.heartbeat_at.is_(None),
                            scan_jobs_table.c.started_at.is_not(None),
                            scan_jobs_table.c.started_at < cutoff,
                        ),
                    ),
                )
            )
        ).all()

    for row in stale_rows:
        job_id: UUID = row.id
        org_id: UUID = row.organization_id
        dom_id: UUID = row.domain_id
        attempts = int(row.attempt_count)

        await release_domain_lock(redis_client, domain_id=dom_id, owner_id=None)

        async with session_factory() as session:
            if attempts < MAX_SCAN_ATTEMPTS:
                await session.execute(
                    update(scan_jobs_table)
                    .where(
                        scan_jobs_table.c.organization_id == org_id,
                        scan_jobs_table.c.id == job_id,
                        scan_jobs_table.c.status == "running",
                    )
                    .values(
                        status="queued",
                        heartbeat_at=None,
                        error_code=None,
                        error_message=None,
                    )
                )
                await session.commit()
                await _default_enqueue_scan(
                    ctx,
                    scan_job_id=job_id,
                    organization_id=org_id,
                    domain_id=dom_id,
                    arq_job_id=f"{job_id}:retry:{attempts}",
                )
                requeued += 1
                logger.warning(
                    "stale_scan_job_requeued",
                    scan_job_id=str(job_id),
                    attempt_count=attempts,
                )
            else:
                await session.execute(
                    update(scan_jobs_table)
                    .where(
                        scan_jobs_table.c.organization_id == org_id,
                        scan_jobs_table.c.id == job_id,
                        scan_jobs_table.c.status == "running",
                    )
                    .values(
                        status="failed",
                        error_code="WORKER_HEARTBEAT_TIMEOUT",
                        error_message="Worker heartbeat timed out after maximum retry attempts.",
                        completed_at=now_utc,
                    )
                )
                await session.commit()
                failed += 1
                logger.error(
                    "stale_scan_job_failed",
                    scan_job_id=str(job_id),
                    attempt_count=attempts,
                )

    return {"requeued": requeued, "failed": failed}


async def enqueue_due_scans(ctx: dict[str, Any]) -> dict[str, int]:
    """Schedule recurring daily/weekly scans for verified due domains with coalescing (§7.2)."""
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    now_utc = datetime.now(UTC)

    enqueued = 0
    coalesced_skipped = 0

    async with session_factory() as session:
        due_domains = (
            await session.execute(
                select(
                    domains_table.c.id,
                    domains_table.c.organization_id,
                    domains_table.c.scan_cadence,
                ).where(
                    domains_table.c.is_verified.is_(True),
                    or_(
                        domains_table.c.verification_expires_at.is_(None),
                        domains_table.c.verification_expires_at > now_utc,
                    ),
                    domains_table.c.scan_cadence.in_(("daily", "weekly")),
                    domains_table.c.next_scan_at.is_not(None),
                    domains_table.c.next_scan_at <= now_utc,
                )
            )
        ).all()

    for dom in due_domains:
        dom_id: UUID = dom.id
        org_id: UUID = dom.organization_id
        cadence = str(dom.scan_cadence)
        next_delta = timedelta(days=1 if cadence == "daily" else 7)

        async with session_factory() as session:
            active_count = await session.scalar(
                select(func.count(scan_jobs_table.c.id)).where(
                    scan_jobs_table.c.organization_id == org_id,
                    scan_jobs_table.c.domain_id == dom_id,
                    scan_jobs_table.c.status.in_(("queued", "running")),
                )
            )
            if int(active_count or 0) > 0:
                coalesced_skipped += 1
                logger.info("scheduled_scan_coalesced", domain_id=str(dom_id))
                continue

            new_scan_id = uuid.uuid4()
            await session.execute(
                scan_jobs_table.insert().values(
                    id=new_scan_id,
                    organization_id=org_id,
                    domain_id=dom_id,
                    trigger_type="scheduled",
                    status="queued",
                    findings_summary={},
                    attempt_count=0,
                    created_at=now_utc,
                    updated_at=now_utc,
                )
            )
            await session.execute(
                update(domains_table)
                .where(
                    domains_table.c.organization_id == org_id,
                    domains_table.c.id == dom_id,
                )
                .values(next_scan_at=now_utc + next_delta)
            )
            await session.commit()

        await _default_enqueue_scan(
            ctx,
            scan_job_id=new_scan_id,
            organization_id=org_id,
            domain_id=dom_id,
            arq_job_id=str(new_scan_id),
        )
        enqueued += 1

    return {"enqueued": enqueued, "coalesced_skipped": coalesced_skipped}


async def _sweep_redis_patterns(redis_client: Redis | None, patterns: tuple[str, ...]) -> int:
    if redis_client is None:
        return 0
    deleted = 0
    for pattern in patterns:
        cursor: int = 0
        while True:
            cursor, keys = await redis_client.scan(cursor=cursor, match=pattern, count=100)
            if keys:
                deleted += int(await redis_client.delete(*keys))
            if cursor == 0:
                break
    return deleted


async def run_org_purge_job(
    ctx: dict[str, Any],
    *,
    purge_job_id: str,
    organization_id: str,
) -> dict[str, Any]:
    """Execute deterministic, resumable 5-step multi-store tenant erasure (INV-11 §9.2)."""
    purge_uuid = UUID(purge_job_id)
    org_uuid = UUID(organization_id)

    settings: WorkerSettingsConfig = ctx.get("settings") or get_worker_settings()
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    redis_client: Redis | None = ctx.get("redis_client")
    report_storage: ReportStorageProtocol = ctx.get("report_storage") or LocalFileReportStorage(
        Path(settings.reports_dir),
    )

    async with session_factory() as session:
        job_row = (
            await session.execute(
                select(
                    org_purge_jobs_table.c.id,
                    org_purge_jobs_table.c.state,
                    org_purge_jobs_table.c.steps_completed,
                    org_purge_jobs_table.c.started_at,
                ).where(org_purge_jobs_table.c.id == purge_uuid)
            )
        ).first()
        if job_row is None:
            logger.warning("org_purge_job_not_found", purge_job_id=purge_job_id)
            return {"status": "missing"}
        if str(job_row.state) == "completed":
            return {
                "status": "completed",
                "steps_completed": dict(job_row.steps_completed or {}),
            }

        steps: dict[str, Any] = dict(job_row.steps_completed or {})
        if job_row.started_at is None:
            await session.execute(
                update(org_purge_jobs_table)
                .where(org_purge_jobs_table.c.id == purge_uuid)
                .values(started_at=datetime.now(UTC))
            )
            await session.commit()

    async def _update_step(state: str, step_key: str | None = None, data: Any = None) -> None:
        if step_key is not None:
            steps[step_key] = data
        async with session_factory() as step_session:
            await step_session.execute(
                update(org_purge_jobs_table)
                .where(org_purge_jobs_table.c.id == purge_uuid)
                .values(state=state, steps_completed=dict(steps))
            )
            await step_session.commit()

    try:
        # Step 1: db_cascade
        if not steps.get("db_cascade"):
            await _update_step("db_cascade")
            async with session_factory() as session:
                await session.execute(
                    delete(organizations_table).where(organizations_table.c.id == org_uuid)
                )
                residual_domains = int(
                    (
                        await session.scalar(
                            select(func.count(domains_table.c.id)).where(
                                domains_table.c.organization_id == org_uuid
                            )
                        )
                    )
                    or 0
                )
                residual_scans = int(
                    (
                        await session.scalar(
                            select(func.count(scan_jobs_table.c.id)).where(
                                scan_jobs_table.c.organization_id == org_uuid
                            )
                        )
                    )
                    or 0
                )
                residual_findings = int(
                    (
                        await session.scalar(
                            select(func.count(findings_table.c.id)).where(
                                findings_table.c.organization_id == org_uuid
                            )
                        )
                    )
                    or 0
                )
                residual_total = residual_domains + residual_scans + residual_findings
                if residual_total != 0:
                    raise RuntimeError("Residual tenant rows remained after cascade delete.")
                await session.commit()
            await _update_step("db_cascade", "db_cascade", {"done": True, "residual_rows": 0})

        # Step 2: bucket_cleanup
        if not steps.get("bucket_cleanup"):
            await _update_step("bucket_cleanup")
            storage_backend: ReportStorageBackend | None = ctx.get("report_storage_backend")
            if storage_backend is not None:
                deleted_files = await storage_backend.delete_org_reports(org_uuid)
            elif settings.report_storage_backend == "s3":
                deleted_files = await build_worker_report_storage(settings).delete_org_reports(
                    org_uuid
                )
            else:
                deleted_files = await asyncio.to_thread(
                    report_storage.delete_org_reports,
                    org_uuid,
                )
            await _update_step(
                "bucket_cleanup",
                "bucket_cleanup",
                {"done": True, "deleted_files": deleted_files},
            )

        # Step 3: redis_sweep
        if not steps.get("redis_sweep"):
            await _update_step("redis_sweep")
            deleted_keys = await _sweep_redis_patterns(
                redis_client,
                (f"quota:org:{org_uuid}:*", f"ratelimit:org:{org_uuid}:*"),
            )
            await _update_step(
                "redis_sweep",
                "redis_sweep",
                {"done": True, "deleted_keys": deleted_keys},
            )

        # Step 4: ai_cache_purge
        if not steps.get("ai_cache_purge"):
            await _update_step("ai_cache_purge")
            async with session_factory() as session:
                del_result = await session.execute(
                    delete(ai_triage_cache_table)
                    .where(
                        ai_triage_cache_table.c.response_json["origin_org_id"].astext
                        == str(org_uuid)
                    )
                    .returning(ai_triage_cache_table.c.cache_key)
                )
                deleted_entries = len(del_result.all())
                await session.commit()
            await _update_step(
                "ai_cache_purge",
                "ai_cache_purge",
                {"done": True, "deleted_entries": deleted_entries},
            )

        # Step 5: completed (no tenant identifiers retained in ledger)
        completed_at = datetime.now(UTC)
        async with session_factory() as session:
            await session.execute(
                update(org_purge_jobs_table)
                .where(org_purge_jobs_table.c.id == purge_uuid)
                .values(
                    state="completed",
                    steps_completed=dict(steps),
                    error_detail=None,
                    completed_at=completed_at,
                )
            )
            await session.commit()

        logger.info("org_purge_job_completed", purge_job_id=purge_job_id)
        return {"status": "completed", "steps_completed": steps}
    except Exception as exc:
        logger.error(
            "org_purge_job_failed",
            purge_job_id=purge_job_id,
            error_type=type(exc).__name__,
        )
        async with session_factory() as err_session:
            await err_session.execute(
                update(org_purge_jobs_table)
                .where(org_purge_jobs_table.c.id == purge_uuid)
                .values(
                    state="failed",
                    steps_completed=dict(steps),
                    error_detail=f"Purge step failed ({type(exc).__name__}).",
                )
            )
            await err_session.commit()
        raise
