"""Continuous automated scan scheduler dispatcher (INV-01, §7.2 coalescing, §7.3 breaker)."""

import inspect
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from redis.exceptions import RedisError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker

from scanner_worker.config import WorkerSettingsConfig, get_worker_settings
from scanner_worker.db import (
    domains_table,
    finding_events_table,
    findings_table,
    organizations_table,
    scan_jobs_table,
)
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

SCHEDULER_LOCK_KEY = "secscan:scheduler:dispatch_lock"
SCHEDULER_LOCK_TTL_SECONDS = 55
KEY_SCHEDULED_SCANS_DISPATCHED = "secscan:metrics:scheduled_scans_dispatched_total"
SCHEDULER_QUEUE_NAME = "queue:fast"

# Canonical monthly scan caps matching apps/api/app/services/billing.py PLAN_CATALOG.
PLAN_MONTHLY_SCAN_LIMITS: dict[str, int] = {
    "free": 4,
    "starter": 12,
    "pro": 60,
    "agency": 300,
}

_ACTIVE_CADENCES: tuple[str, ...] = ("daily", "weekly", "monthly")
_DEFAULT_DB_MAX_SCANS_PER_MONTH = 4

_LOCK_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""

EnqueueScanFn = Callable[[UUID, UUID, UUID, str | None], Awaitable[None]]


@dataclass(frozen=True)
class SchedulerTickStats:
    """Telemetry summary returned by each dispatch_due_scheduled_scans execution."""

    dispatched: int = 0
    skipped_expired: int = 0
    skipped_active: int = 0
    skipped_quota: int = 0
    reopened_expired_risks: int = 0
    locked_out: bool = False
    circuit_breaker_open: bool = False
    scanned_candidates: int = 0


async def reopen_expired_risk_acceptances(
    conn: AsyncSession | AsyncConnection,
    *,
    now: datetime | None = None,
    organization_id: UUID | None = None,
    domain_id: UUID | None = None,
    scan_job_id: UUID | None = None,
) -> int:
    """Transition expired accepted_risk findings back to open and log reopened events."""
    now_utc = now.astimezone(UTC) if now is not None else datetime.now(UTC)

    stmt = (
        select(
            findings_table.c.id,
            findings_table.c.organization_id,
            findings_table.c.domain_id,
            findings_table.c.risk_accepted_until,
        )
        .where(
            findings_table.c.status == "accepted_risk",
            findings_table.c.risk_accepted_until.is_not(None),
            findings_table.c.risk_accepted_until <= now_utc,
        )
        .with_for_update(skip_locked=True)
    )
    if organization_id is not None:
        stmt = stmt.where(findings_table.c.organization_id == organization_id)
    if domain_id is not None:
        stmt = stmt.where(findings_table.c.domain_id == domain_id)

    expired_rows = (await conn.execute(stmt)).all()
    if not expired_rows:
        return 0

    for row in expired_rows:
        finding_id: UUID = row.id
        org_id: UUID = row.organization_id
        expired_at: datetime | None = row.risk_accepted_until
        expiry_label = expired_at.isoformat() if expired_at is not None else now_utc.isoformat()

        await conn.execute(
            update(findings_table)
            .where(
                findings_table.c.organization_id == org_id,
                findings_table.c.id == finding_id,
            )
            .values(
                status="open",
                risk_accepted_until=None,
                last_seen_at=now_utc,
            )
        )
        await conn.execute(
            finding_events_table.insert().values(
                id=uuid.uuid4(),
                organization_id=org_id,
                finding_id=finding_id,
                scan_job_id=scan_job_id,
                event_type="reopened",
                actor_user_id=None,
                previous_status="accepted_risk",
                new_status="open",
                note=f"risk_acceptance_expired (expired_at={expiry_label})",
                created_at=now_utc,
            )
        )

    reopened_count = len(expired_rows)
    logger.info("risk_acceptances_expired_reopened", count=reopened_count)
    return reopened_count


def compute_next_scan_at(
    reference_utc: datetime,
    scan_cadence: str,
    preferred_scan_hour_utc: int,
) -> datetime | None:
    """Compute the next UTC cadence slot strictly after reference_utc."""
    if scan_cadence == "manual":
        return None

    base_utc = reference_utc.astimezone(UTC)
    clamped_hour = max(0, min(23, int(preferred_scan_hour_utc)))

    if scan_cadence == "daily":
        delta = timedelta(days=1)
    elif scan_cadence == "weekly":
        delta = timedelta(days=7)
    elif scan_cadence == "monthly":
        delta = timedelta(days=30)
    else:
        return None

    candidate = (base_utc + delta).replace(
        hour=clamped_hour,
        minute=0,
        second=0,
        microsecond=0,
    )
    while candidate <= base_utc:
        candidate += delta
    return candidate


def _resolve_monthly_scan_limit(plan_tier: str, org_max_scans: int | None) -> int:
    """Resolve effective monthly scan limit honoring PLAN_CATALOG and custom org overrides."""
    tier = plan_tier.strip().lower()
    catalog_limit = PLAN_MONTHLY_SCAN_LIMITS.get(tier, PLAN_MONTHLY_SCAN_LIMITS["free"])
    if org_max_scans is not None and org_max_scans > 0:
        if tier != "free" and org_max_scans == _DEFAULT_DB_MAX_SCANS_PER_MONTH:
            return catalog_limit
        return int(org_max_scans)
    return catalog_limit


async def _maybe_await(result: Any) -> Any:
    if inspect.isawaitable(result):
        return await result
    return result


async def _acquire_scheduler_lock(redis_client: Any, token: str) -> bool:
    if redis_client is None:
        return True
    acquired = await _maybe_await(
        redis_client.set(
            SCHEDULER_LOCK_KEY,
            token,
            nx=True,
            ex=SCHEDULER_LOCK_TTL_SECONDS,
        )
    )
    return bool(acquired)


async def _release_scheduler_lock(redis_client: Any, token: str) -> None:
    if redis_client is None:
        return
    try:
        await _maybe_await(redis_client.eval(_LOCK_RELEASE_LUA, 1, SCHEDULER_LOCK_KEY, token))
    except (RedisError, OSError, TimeoutError) as exc:
        logger.debug("scheduler_lock_release_failed", error_type=type(exc).__name__)


async def _read_queue_depth(redis_client: Any, queue_key: str) -> int:
    """Read live Redis ARQ queue depth supporting sorted sets (ZCARD) and lists (LLEN)."""
    if redis_client is None:
        return 0
    type_fn = getattr(redis_client, "type", None)
    zcard_fn = getattr(redis_client, "zcard", None)
    llen_fn = getattr(redis_client, "llen", None)
    try:
        if callable(type_fn):
            raw_type = await _maybe_await(type_fn(queue_key))
            key_type = (
                raw_type.decode("utf-8", errors="ignore")
                if isinstance(raw_type, bytes)
                else str(raw_type)
            )
            if key_type == "zset" and callable(zcard_fn):
                return max(0, int(await _maybe_await(zcard_fn(queue_key))))
            if key_type == "list" and callable(llen_fn):
                return max(0, int(await _maybe_await(llen_fn(queue_key))))
            return 0
        if callable(zcard_fn):
            return max(0, int(await _maybe_await(zcard_fn(queue_key))))
        if callable(llen_fn):
            return max(0, int(await _maybe_await(llen_fn(queue_key))))
    except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
        logger.debug(
            "scheduler_queue_depth_read_failed",
            queue_key=queue_key,
            error_type=type(exc).__name__,
        )
    return 0


async def _enqueue_scheduled_scan(
    ctx: dict[str, Any],
    *,
    scan_job_id: UUID,
    organization_id: UUID,
    domain_id: UUID,
) -> None:
    custom: EnqueueScanFn | None = ctx.get("enqueue_scan_job")
    if custom is not None:
        await custom(scan_job_id, organization_id, domain_id, str(scan_job_id))
        return
    arq_pool = ctx.get("redis")
    if arq_pool is None:
        logger.warning("scheduler_arq_pool_unavailable", scan_job_id=str(scan_job_id))
        return
    await arq_pool.enqueue_job(
        "run_scan_job",
        scan_job_id=str(scan_job_id),
        organization_id=str(organization_id),
        domain_id=str(domain_id),
        _job_id=str(scan_job_id),
        _queue_name=SCHEDULER_QUEUE_NAME,
    )


async def dispatch_due_scheduled_scans(
    ctx: dict[str, Any],
    *,
    now: datetime | None = None,
    batch_limit: int = 25,
) -> SchedulerTickStats:
    """Dispatch due recurring scans with Redis lock, breaker, INV-01, overlap, and quota checks."""
    now_utc = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    settings: WorkerSettingsConfig | None = ctx.get("settings")
    if settings is None:
        try:
            settings = get_worker_settings()
        except Exception:
            settings = None

    redis_client = ctx.get("redis_client") or ctx.get("redis")
    max_queue_depth = int(
        ctx.get(
            "max_queue_depth",
            settings.max_queue_depth if settings is not None else 1000,
        )
    )

    lock_token = uuid.uuid4().hex
    if not await _acquire_scheduler_lock(redis_client, lock_token):
        logger.info("scheduler_tick_locked_out")
        return SchedulerTickStats(locked_out=True)

    try:
        # Queue-Flood Circuit Breaker (§7.3)
        fast_depth = await _read_queue_depth(redis_client, "queue:fast")
        deep_depth = await _read_queue_depth(redis_client, "queue:deep")
        current_depth = max(fast_depth, deep_depth)
        if current_depth >= max_queue_depth:
            logger.warning(
                "scheduler_paused_circuit_breaker",
                fast_depth=fast_depth,
                deep_depth=deep_depth,
                max_queue_depth=max_queue_depth,
            )
            return SchedulerTickStats(circuit_breaker_open=True)

        month_start = datetime(now_utc.year, now_utc.month, 1, tzinfo=UTC)
        dispatched_jobs: list[tuple[UUID, UUID, UUID]] = []
        skipped_expired = 0
        skipped_active = 0
        skipped_quota = 0
        scanned_candidates = 0
        reopened_expired_risks = 0

        async with session_factory() as session:
            reopened_expired_risks = await reopen_expired_risk_acceptances(
                session,
                now=now_utc,
            )
            candidate_rows = (
                await session.execute(
                    select(
                        domains_table.c.id,
                        domains_table.c.organization_id,
                        domains_table.c.hostname,
                        domains_table.c.is_verified,
                        domains_table.c.verification_expires_at,
                        domains_table.c.scan_cadence,
                        domains_table.c.preferred_scan_hour_utc,
                        organizations_table.c.plan_tier,
                        organizations_table.c.max_scans_per_month,
                    )
                    .select_from(
                        domains_table.join(
                            organizations_table,
                            domains_table.c.organization_id == organizations_table.c.id,
                        )
                    )
                    .where(
                        domains_table.c.scan_cadence.in_(_ACTIVE_CADENCES),
                        domains_table.c.next_scan_at.is_not(None),
                        domains_table.c.next_scan_at <= now_utc,
                        organizations_table.c.purge_requested_at.is_(None),
                        organizations_table.c.purge_state.is_(None),
                    )
                    .order_by(domains_table.c.next_scan_at.asc(), domains_table.c.id.asc())
                    .limit(max(1, batch_limit))
                    .with_for_update(of=domains_table, skip_locked=True)
                )
            ).all()

            scanned_candidates = len(candidate_rows)
            org_monthly_counts: dict[UUID, int] = {}
            org_batch_dispatched: dict[UUID, int] = defaultdict(int)

            for row in candidate_rows:
                dom_id: UUID = row.id
                org_id: UUID = row.organization_id
                cadence = str(row.scan_cadence)
                preferred_hour = int(row.preferred_scan_hour_utc)
                is_verified = bool(row.is_verified)
                expires_at: datetime | None = row.verification_expires_at

                # 1. Fail-closed INV-01 Ownership & Expiry check
                if not is_verified or expires_at is None or expires_at <= now_utc:
                    skipped_expired += 1
                    logger.warning(
                        "scheduler_skipped_unverified_or_expired",
                        organization_id=str(org_id),
                        domain_id=str(dom_id),
                        is_verified=is_verified,
                        expired=(expires_at is None or expires_at <= now_utc),
                    )
                    continue

                # 2. Anti-Overlap Guard (§7.2 coalescing)
                active_count = await session.scalar(
                    select(func.count(scan_jobs_table.c.id)).where(
                        scan_jobs_table.c.organization_id == org_id,
                        scan_jobs_table.c.domain_id == dom_id,
                        scan_jobs_table.c.status.in_(("queued", "running")),
                    )
                )
                if int(active_count or 0) > 0:
                    skipped_active += 1
                    logger.info(
                        "scheduler_skipped_active_scan",
                        organization_id=str(org_id),
                        domain_id=str(dom_id),
                    )
                    continue

                # 3. Monthly Plan Quota Enforcement
                if org_id not in org_monthly_counts:
                    db_monthly = await session.scalar(
                        select(func.count(scan_jobs_table.c.id)).where(
                            scan_jobs_table.c.organization_id == org_id,
                            scan_jobs_table.c.created_at >= month_start,
                        )
                    )
                    org_monthly_counts[org_id] = int(db_monthly or 0)

                monthly_limit = _resolve_monthly_scan_limit(
                    str(row.plan_tier),
                    int(row.max_scans_per_month) if row.max_scans_per_month is not None else None,
                )
                used_this_month = org_monthly_counts[org_id] + org_batch_dispatched[org_id]
                next_slot = compute_next_scan_at(now_utc, cadence, preferred_hour)

                if used_this_month >= monthly_limit:
                    skipped_quota += 1
                    await session.execute(
                        update(domains_table)
                        .where(
                            domains_table.c.organization_id == org_id,
                            domains_table.c.id == dom_id,
                        )
                        .values(next_scan_at=next_slot)
                    )
                    logger.warning(
                        "scheduler_skipped_quota_exceeded",
                        organization_id=str(org_id),
                        domain_id=str(dom_id),
                        used_this_month=used_this_month,
                        monthly_limit=monthly_limit,
                    )
                    continue

                # 4. Atomic Scan Creation & next_scan_at Advancement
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
                    .values(next_scan_at=next_slot)
                )
                dispatched_jobs.append((new_scan_id, org_id, dom_id))
                org_batch_dispatched[org_id] += 1

            await session.commit()

        # Enqueue committed jobs onto ARQ after transaction commit
        for scan_id, org_id, dom_id in dispatched_jobs:
            await _enqueue_scheduled_scan(
                ctx,
                scan_job_id=scan_id,
                organization_id=org_id,
                domain_id=dom_id,
            )

        dispatched_count = len(dispatched_jobs)
        if dispatched_count > 0 and redis_client is not None:
            try:
                await _maybe_await(
                    redis_client.incrby(KEY_SCHEDULED_SCANS_DISPATCHED, dispatched_count)
                )
            except (RedisError, OSError, TimeoutError) as exc:
                logger.debug("scheduler_metric_write_failed", error_type=type(exc).__name__)

        logger.info(
            "scheduler_tick_completed",
            dispatched=dispatched_count,
            skipped_expired=skipped_expired,
            skipped_active=skipped_active,
            skipped_quota=skipped_quota,
            reopened_expired_risks=reopened_expired_risks,
            scanned_candidates=scanned_candidates,
        )
        return SchedulerTickStats(
            dispatched=dispatched_count,
            skipped_expired=skipped_expired,
            skipped_active=skipped_active,
            skipped_quota=skipped_quota,
            reopened_expired_risks=reopened_expired_risks,
            scanned_candidates=scanned_candidates,
        )
    finally:
        await _release_scheduler_lock(redis_client, lock_token)
