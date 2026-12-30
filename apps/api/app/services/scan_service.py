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
from app.schemas.scan import ScanDiffFindingItem, ScanDiffResponse, ScanDiffSummary
from app.services.exceptions import (
    ConflictError,
    DomainNotFoundError,
    DomainNotVerifiedError,
    QuotaExceededError,
    ScanNotFoundError,
    ScanStateConflictError,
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
        idempotency_key: str | None = None,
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

        clean_idem_key = (
            idempotency_key.strip()[:128]
            if idempotency_key is not None and idempotency_key.strip()
            else None
        )
        if clean_idem_key is not None:
            existing_scan_id = await audit_repo.find_scan_id_by_idempotency_key(
                self._session,
                auth.organization_id,
                clean_idem_key,
            )
            if existing_scan_id is not None:
                existing_job = await scan_repo.get_scan_job(
                    self._session,
                    auth.organization_id,
                    existing_scan_id,
                )
                if existing_job is not None:
                    if existing_job.domain_id != domain_id:
                        raise ConflictError(
                            "Idempotency-Key was already used for a different domain.",
                        )
                    return existing_job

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
        audit_meta: dict[str, Any] = {
            "domain_id": str(domain.id),
            "hostname": domain.hostname,
            "trigger_type": trigger_type,
        }
        if clean_idem_key is not None:
            audit_meta["idempotency_key"] = clean_idem_key
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="scan.triggered",
            resource_type="scan_job",
            resource_id=job.id,
            metadata=audit_meta,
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

    @staticmethod
    def _to_diff_finding_item(finding: Finding, domain_name: str) -> ScanDiffFindingItem:
        target_url = (finding.normalized_target or "").strip()
        if not target_url and isinstance(finding.evidence, dict):
            for key in ("location", "url", "target"):
                val = finding.evidence.get(key)
                if isinstance(val, str) and val.strip():
                    target_url = val.strip()
                    break
        if not target_url:
            target_url = domain_name
        return ScanDiffFindingItem(
            finding_id=finding.id,
            title=finding.title,
            severity=finding.severity,
            status=finding.status,
            plugin_name=finding.plugin_id,
            target_url=target_url,
            cwe_id=finding.cwe_id,
            cvss_score=float(finding.cvss_score) if finding.cvss_score is not None else None,
        )

    async def get_scan_diff(
        self,
        auth: AuthContext,
        *,
        scan_id: UUID,
    ) -> ScanDiffResponse:
        """Compute scan-to-scan finding lifecycle diff and score delta for a completed scan."""
        job = await self.get_scan(auth, scan_id=scan_id)
        if job.status != "completed":
            raise ScanStateConflictError("Scan diff is only available for completed scans.")

        domain = await domain_repo.get_by_id(self._session, auth.organization_id, job.domain_id)
        domain_name = domain.hostname if domain is not None else str(job.domain_id)

        previous_scan = await scan_repo.get_previous_completed_scan(
            self._session,
            auth.organization_id,
            domain_id=job.domain_id,
            current_scan=job,
        )
        diff_events = await scan_repo.list_diff_events_for_scan(
            self._session,
            auth.organization_id,
            scan_id,
        )

        new_findings: list[ScanDiffFindingItem] = []
        reopened_findings: list[ScanDiffFindingItem] = []
        resolved_findings: list[ScanDiffFindingItem] = []
        seen_new: set[UUID] = set()
        seen_reopened: set[UUID] = set()
        seen_resolved: set[UUID] = set()

        for event_type, finding in diff_events:
            item = self._to_diff_finding_item(finding, domain_name)
            if event_type == "detected" and finding.id not in seen_new:
                seen_new.add(finding.id)
                new_findings.append(item)
            elif event_type == "reopened" and finding.id not in seen_reopened:
                seen_reopened.add(finding.id)
                reopened_findings.append(item)
            elif event_type == "resolved" and finding.id not in seen_resolved:
                seen_resolved.add(finding.id)
                resolved_findings.append(item)

        exclude_ids = seen_new | seen_reopened | seen_resolved
        persistent_rows, persistent_total = await scan_repo.list_persistent_open_findings_for_scan(
            self._session,
            auth.organization_id,
            domain_id=job.domain_id,
            scan_id=scan_id,
            scan_completed_at=job.completed_at,
            exclude_finding_ids=exclude_ids,
            limit=50,
        )
        persistent_findings = [
            self._to_diff_finding_item(finding, domain_name) for finding in persistent_rows
        ]

        previous_score = previous_scan.score if previous_scan is not None else None
        score_delta = (
            job.score - previous_score
            if job.score is not None and previous_score is not None
            else None
        )

        return ScanDiffResponse(
            scan_id=job.id,
            domain_id=job.domain_id,
            domain_name=domain_name,
            completed_at=job.completed_at,
            previous_scan_id=previous_scan.id if previous_scan is not None else None,
            previous_completed_at=(
                previous_scan.completed_at if previous_scan is not None else None
            ),
            current_score=job.score,
            previous_score=previous_score,
            score_delta=score_delta,
            is_baseline=previous_scan is None,
            summary=ScanDiffSummary(
                new_count=len(new_findings),
                reopened_count=len(reopened_findings),
                resolved_count=len(resolved_findings),
                persistent_count=persistent_total,
            ),
            new_findings=new_findings,
            reopened_findings=reopened_findings,
            resolved_findings=resolved_findings,
            persistent_findings=persistent_findings,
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
