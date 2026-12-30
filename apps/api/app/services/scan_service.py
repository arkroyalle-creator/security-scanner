"""Multi-tenant scan orchestration service enforcing INV-01, plan quotas, and audit logs."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.circuit_breaker import assert_queue_capacity
from app.core.config import Settings, get_app_settings
from app.core.logging import get_logger
from app.core.metrics import PrometheusMetricsRegistry, get_metrics_registry
from app.core.queue import ScanQueueProtocol, get_scan_queue
from app.core.rate_limit import ServiceUnavailableError
from app.core.redis import AsyncRedisClient, get_redis
from app.db.repositories import audit_repo, domain_repo, org_repo, scan_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.services.exceptions import (
    DomainNotFoundError,
    DomainNotVerifiedError,
    QuotaExceededError,
    ScanNotFoundError,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class PlanScanLimits:
    """Concurrency and monthly scan quota limits per organization plan tier."""

    max_concurrent: int
    max_per_month: int


PLAN_SCAN_LIMITS: dict[str, PlanScanLimits] = {
    "free": PlanScanLimits(max_concurrent=1, max_per_month=5),
    "starter": PlanScanLimits(max_concurrent=2, max_per_month=60),
    "pro": PlanScanLimits(max_concurrent=5, max_per_month=300),
    "agency": PlanScanLimits(max_concurrent=15, max_per_month=1500),
}
_DEFAULT_LIMITS = PLAN_SCAN_LIMITS["free"]


class ScanService:
    """Orchestrates scan job triggering, quota checks, cancellation, and findings queries."""

    def __init__(
        self,
        session: AsyncSession,
        queue: ScanQueueProtocol,
        *,
        redis_client: Any = None,
        settings: Settings | None = None,
        metrics: PrometheusMetricsRegistry | None = None,
    ) -> None:
        self._session = session
        self._queue = queue
        self._redis = redis_client
        self._settings = settings
        self._metrics = metrics

    async def trigger_scan(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID,
        trigger_type: str = "manual",
        ip_address: str | None = None,
    ) -> ScanJob:
        """Validate circuit breaker, INV-01 & plan quotas, persist scan + audit, and enqueue."""
        if self._redis is not None and self._settings is not None:
            await assert_queue_capacity(
                self._redis,
                queue_name="deep",
                max_depth=self._settings.max_queue_depth,
                retry_after_seconds=self._settings.circuit_breaker_retry_after_seconds,
                metrics=self._metrics,
            )

        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise DomainNotFoundError("Organization not found.")

        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        now_utc = datetime.now(UTC)
        is_expired = (
            domain.verification_expires_at is not None
            and domain.verification_expires_at <= now_utc
        )
        if not domain.is_verified or is_expired:
            raise DomainNotVerifiedError(
                f"Domain '{domain.hostname}' must have a valid, non-expired ownership "
                "verification before scanning.",
            )

        limits = PLAN_SCAN_LIMITS.get(org.plan_tier, _DEFAULT_LIMITS)
        active_count = await scan_repo.count_active_scans(self._session, auth.organization_id)
        if active_count >= limits.max_concurrent:
            raise QuotaExceededError(
                f"Concurrent scan limit reached ({limits.max_concurrent} active scan(s) max "
                f"for '{org.plan_tier}' plan).",
            )

        window_start = now_utc - timedelta(days=30)
        monthly_count = await scan_repo.count_scans_in_window(
            self._session,
            auth.organization_id,
            window_start,
        )
        if monthly_count >= limits.max_per_month:
            raise QuotaExceededError(
                f"Monthly scan quota reached ({limits.max_per_month} scan(s)/30d max "
                f"for '{org.plan_tier}' plan).",
            )

        job = await scan_repo.create_scan_job(
            self._session,
            auth.organization_id,
            domain_id=domain.id,
            trigger_type=trigger_type,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="scan.triggered",
            resource_type="scan_job",
            resource_id=job.id,
            metadata={
                "domain_id": str(domain.id),
                "hostname": domain.hostname,
                "trigger_type": trigger_type,
            },
            ip_address=ip_address,
        )
        await self._session.commit()

        try:
            await self._queue.enqueue_scan_job(
                scan_job_id=job.id,
                organization_id=auth.organization_id,
                domain_id=domain.id,
                queue_name="queue:fast",
            )
        except Exception as exc:
            logger.error(
                "scan_enqueue_failed",
                scan_job_id=str(job.id),
                organization_id=str(auth.organization_id),
                error_type=type(exc).__name__,
            )
            await scan_repo.mark_scan_failed(
                self._session,
                auth.organization_id,
                job.id,
                error_code="QUEUE_ENQUEUE_FAILED",
                error_message="Failed to dispatch scan job to execution queue.",
            )
            await self._session.commit()
            raise ServiceUnavailableError(
                "Scan execution queue is temporarily unavailable.",
            ) from exc

        return job

    async def get_scan(self, auth: AuthContext, *, scan_id: UUID) -> ScanJob:
        """Return a tenant-scoped scan job or raise ScanNotFoundError."""
        job = await scan_repo.get_scan_job(self._session, auth.organization_id, scan_id)
        if job is None:
            raise ScanNotFoundError(f"Scan job '{scan_id}' not found.")
        return job

    async def list_scans(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID | None = None,
        cursor: datetime | None = None,
        limit: int = 20,
    ) -> tuple[list[ScanJob], datetime | None]:
        """List tenant-scoped scan jobs with created_at cursor pagination."""
        rows = await scan_repo.list_scan_jobs(
            self._session,
            auth.organization_id,
            domain_id=domain_id,
            cursor=cursor,
            limit=limit + 1,
        )
        if len(rows) > limit:
            page = rows[:limit]
            return (page, page[-1].created_at)
        return (rows, None)

    async def cancel_scan(
        self,
        auth: AuthContext,
        *,
        scan_id: UUID,
        ip_address: str | None = None,
    ) -> ScanJob:
        """Cancel an active scan job and record scan.cancelled audit event."""
        cancelled = await scan_repo.cancel_scan_job(self._session, auth.organization_id, scan_id)
        if cancelled is None:
            raise ScanNotFoundError(f"Scan job '{scan_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="scan.cancelled",
            resource_type="scan_job",
            resource_id=cancelled.id,
            metadata={"domain_id": str(cancelled.domain_id)},
            ip_address=ip_address,
        )
        await self._session.commit()
        return cancelled

    async def list_scan_findings(
        self,
        auth: AuthContext,
        *,
        scan_id: UUID,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[Finding]:
        """List tenant-scoped findings for a scan job after verifying scan ownership."""
        await self.get_scan(auth, scan_id=scan_id)
        return await scan_repo.list_findings_for_scan(
            self._session,
            auth.organization_id,
            scan_id,
            severity=severity,
            status=status,
            limit=limit,
        )


def get_scan_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    queue: Annotated[ScanQueueProtocol, Depends(get_scan_queue)],
    redis_client: Annotated[AsyncRedisClient, Depends(get_redis)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    metrics: Annotated[PrometheusMetricsRegistry, Depends(get_metrics_registry)],
) -> ScanService:
    """FastAPI dependency assembling ScanService (keeps api/v1 free of SQLAlchemy)."""
    return ScanService(
        session=session,
        queue=queue,
        redis_client=redis_client,
        settings=settings,
        metrics=metrics,
    )
