"""Tenant-scoped scan jobs, findings, and assets repository (INV-02)."""

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.domain import Domain
from app.models.finding import Finding
from app.models.finding_event import FindingEvent
from app.models.scan_job import ScanJob
from app.services.exceptions import ScanStateConflictError

_ACTIVE_SCAN_STATUSES = ("queued", "running")
_DIFF_EVENT_TYPES = ("detected", "reopened", "resolved")
_PERSISTENT_OPEN_STATUSES = ("open", "acknowledged", "accepted_risk")
_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


async def count_active_scans(session: AsyncSession, organization_id: UUID) -> int:
    """Count queued or running scan jobs belonging to organization_id."""
    stmt = select(func.count(ScanJob.id)).where(
        ScanJob.organization_id == organization_id,
        ScanJob.status.in_(_ACTIVE_SCAN_STATUSES),
    )
    return int((await session.execute(stmt)).scalar_one())


async def count_scans_in_window(
    session: AsyncSession,
    organization_id: UUID,
    since: datetime,
) -> int:
    """Count scan jobs created since the given timestamp for monthly quota enforcement."""
    stmt = select(func.count(ScanJob.id)).where(
        ScanJob.organization_id == organization_id,
        ScanJob.created_at >= since,
    )
    return int((await session.execute(stmt)).scalar_one())


async def create_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    trigger_type: str,
) -> ScanJob:
    """Insert a new queued scan job scoped to organization_id."""
    job = ScanJob(
        organization_id=organization_id,
        domain_id=domain_id,
        trigger_type=trigger_type,
        status="queued",
    )
    session.add(job)
    await session.flush()
    await session.refresh(job)
    return job


async def get_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
) -> ScanJob | None:
    """Fetch a single scan job strictly scoped to organization_id."""
    stmt = select(ScanJob).where(
        ScanJob.organization_id == organization_id,
        ScanJob.id == scan_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_scan_jobs(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID | None = None,
    cursor: datetime | None = None,
    limit: int = 20,
) -> list[ScanJob]:
    """List tenant-scoped scan jobs ordered newest-first with created_at cursor pagination."""
    stmt = select(ScanJob).where(ScanJob.organization_id == organization_id)
    if domain_id is not None:
        stmt = stmt.where(ScanJob.domain_id == domain_id)
    if cursor is not None:
        stmt = stmt.where(ScanJob.created_at < cursor)
    stmt = stmt.order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def cancel_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
) -> ScanJob | None:
    """Atomically transition a queued/running scan to cancelled; raise conflict if terminal."""
    stmt = (
        select(ScanJob)
        .where(
            ScanJob.organization_id == organization_id,
            ScanJob.id == scan_id,
        )
        .with_for_update()
    )
    job = (await session.execute(stmt)).scalar_one_or_none()
    if job is None:
        return None
    if job.status not in _ACTIVE_SCAN_STATUSES:
        raise ScanStateConflictError(
            f"Scan job '{scan_id}' cannot be cancelled from terminal status '{job.status}'.",
        )
    job.status = "cancelled"
    job.completed_at = datetime.now(UTC)
    await session.flush()
    await session.refresh(job)
    return job


async def mark_scan_failed(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
    *,
    error_code: str,
    error_message: str,
) -> ScanJob | None:
    """Mark a tenant-scoped scan job as failed with a structured error code."""
    job = await get_scan_job(session, organization_id, scan_id)
    if job is None:
        return None
    job.status = "failed"
    job.error_code = error_code
    job.error_message = error_message
    job.completed_at = datetime.now(UTC)
    await session.flush()
    await session.refresh(job)
    return job


async def list_findings_for_scan(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
    *,
    severity: str | None = None,
    status: str | None = None,
    limit: int = 50,
) -> list[Finding]:
    """List findings for scan_id ordered by severity priority then first_seen_at DESC."""
    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=5)
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        or_(Finding.last_scan_id == scan_id, Finding.first_scan_id == scan_id),
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    stmt = stmt.order_by(severity_rank.asc(), Finding.first_seen_at.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def list_assets_for_domain(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    limit: int = 100,
) -> list[Asset]:
    """List discovered assets for domain_id scoped to organization_id."""
    stmt = (
        select(Asset)
        .where(
            Asset.organization_id == organization_id,
            Asset.domain_id == domain_id,
        )
        .order_by(Asset.last_seen_at.desc())
        .limit(limit)
    )
    return list((await session.execute(stmt)).scalars().all())


async def get_previous_completed_scan(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    current_scan: ScanJob,
) -> ScanJob | None:
    """Return the immediately preceding completed scan for the same domain and org."""
    stmt = select(ScanJob).where(
        ScanJob.organization_id == organization_id,
        ScanJob.domain_id == domain_id,
        ScanJob.id != current_scan.id,
        ScanJob.status == "completed",
    )
    if current_scan.completed_at is not None:
        stmt = stmt.where(
            or_(
                ScanJob.completed_at < current_scan.completed_at,
                and_(
                    ScanJob.completed_at == current_scan.completed_at,
                    ScanJob.created_at < current_scan.created_at,
                ),
                and_(
                    ScanJob.completed_at.is_(None),
                    ScanJob.created_at < current_scan.created_at,
                ),
            )
        )
    else:
        stmt = stmt.where(ScanJob.created_at < current_scan.created_at)

    stmt = stmt.order_by(
        ScanJob.completed_at.desc().nullslast(),
        ScanJob.created_at.desc(),
        ScanJob.id.desc(),
    ).limit(1)
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_diff_events_for_scan(
    session: AsyncSession,
    organization_id: UUID,
    scan_id: UUID,
) -> list[tuple[str, Finding]]:
    """Return (event_type, Finding) pairs for detected/reopened/resolved events on scan_id."""
    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=5)
    stmt = (
        select(FindingEvent.event_type, Finding)
        .join(Finding, FindingEvent.finding_id == Finding.id)
        .where(
            FindingEvent.organization_id == organization_id,
            Finding.organization_id == organization_id,
            FindingEvent.scan_job_id == scan_id,
            FindingEvent.event_type.in_(_DIFF_EVENT_TYPES),
        )
        .order_by(
            severity_rank.asc(),
            Finding.title.asc(),
            FindingEvent.created_at.asc(),
        )
    )
    rows = (await session.execute(stmt)).all()
    return [(str(event_type), finding) for event_type, finding in rows]


async def list_persistent_open_findings_for_scan(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    scan_id: UUID,
    scan_completed_at: datetime | None,
    exclude_finding_ids: set[UUID],
    limit: int = 50,
) -> tuple[list[Finding], int]:
    """Return (capped persistent findings, exact persistent count) open prior to and on scan_id."""
    open_conditions = [
        and_(
            Finding.last_scan_id == scan_id,
            Finding.status.in_(_PERSISTENT_OPEN_STATUSES),
        ),
    ]
    if scan_completed_at is not None:
        open_conditions.append(
            and_(
                Finding.status.in_(_PERSISTENT_OPEN_STATUSES),
                Finding.first_seen_at <= scan_completed_at,
            )
        )
        open_conditions.append(
            and_(
                Finding.status == "fixed",
                Finding.resolved_at.is_not(None),
                Finding.resolved_at > scan_completed_at,
                Finding.first_seen_at < scan_completed_at,
            )
        )
    else:
        open_conditions.append(Finding.status.in_(_PERSISTENT_OPEN_STATUSES))

    filters = [
        Finding.organization_id == organization_id,
        Finding.domain_id == domain_id,
        or_(Finding.first_scan_id.is_(None), Finding.first_scan_id != scan_id),
        or_(*open_conditions),
    ]
    if exclude_finding_ids:
        filters.append(Finding.id.notin_(exclude_finding_ids))

    total_stmt = select(func.count(Finding.id)).where(*filters)
    total_count = int((await session.execute(total_stmt)).scalar_one())

    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=5)
    rows_stmt = (
        select(Finding)
        .where(*filters)
        .order_by(severity_rank.asc(), Finding.first_seen_at.desc(), Finding.id.desc())
        .limit(limit)
    )
    items = list((await session.execute(rows_stmt)).scalars().all())
    return (items, total_count)


@dataclass(frozen=True)
class ImportedFindingSpec:
    """Validated, INV-06-redacted finding record ready for tenant-scoped upsert."""

    fingerprint: str
    normalized_target: str
    plugin_id: str
    title: str
    severity: str
    cvss_score: Decimal | None
    cwe_id: str | None
    owasp_category: str | None
    evidence: dict[str, Any]
    remediation_summary: str | None


async def create_imported_scan_job(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    trigger_type: str,
    source: str,
    engagement_ref: str | None,
    score: int,
    findings_summary: dict[str, Any],
    completed_at: datetime,
) -> ScanJob:
    """Insert a completed scan_job representing an authorized external import (INV-02)."""
    job = ScanJob(
        organization_id=organization_id,
        domain_id=domain_id,
        trigger_type=trigger_type,
        source=source,
        engagement_ref=engagement_ref,
        status="completed",
        score=score,
        findings_summary=findings_summary,
        started_at=completed_at,
        completed_at=completed_at,
    )
    session.add(job)
    await session.flush()
    await session.refresh(job)
    return job


async def upsert_imported_findings(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID,
    scan_id: UUID,
    actor_user_id: UUID | None,
    items: list[ImportedFindingSpec],
    score: int,
    observed_at: datetime,
) -> int:
    """Idempotently upsert imported findings, emit FindingEvents, and update domain score."""
    if items:
        fingerprints = [item.fingerprint for item in items]
        existing_rows = list(
            (
                await session.execute(
                    select(Finding).where(
                        Finding.organization_id == organization_id,
                        Finding.domain_id == domain_id,
                        Finding.fingerprint.in_(fingerprints),
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_by_fp = {row.fingerprint: row for row in existing_rows}

        for spec in items:
            existing = existing_by_fp.get(spec.fingerprint)
            if existing is not None:
                prev_status = existing.status
                existing.last_scan_id = scan_id
                existing.last_seen_at = observed_at
                existing.evidence = spec.evidence
                if spec.remediation_summary:
                    existing.remediation_summary = spec.remediation_summary
                if existing.status == "fixed":
                    existing.status = "open"
                    existing.resolved_at = None
                    session.add(
                        FindingEvent(
                            organization_id=organization_id,
                            finding_id=existing.id,
                            scan_job_id=scan_id,
                            event_type="reopened",
                            actor_user_id=actor_user_id,
                            previous_status=prev_status,
                            new_status="open",
                            note="Reopened via authorized external scan import.",
                        )
                    )
            else:
                finding = Finding(
                    organization_id=organization_id,
                    domain_id=domain_id,
                    first_scan_id=scan_id,
                    last_scan_id=scan_id,
                    fingerprint=spec.fingerprint,
                    normalized_target=spec.normalized_target,
                    plugin_id=spec.plugin_id,
                    title=spec.title,
                    severity=spec.severity,
                    status="open",
                    cvss_score=spec.cvss_score,
                    cwe_id=spec.cwe_id,
                    owasp_category=spec.owasp_category,
                    evidence=spec.evidence,
                    remediation_summary=spec.remediation_summary,
                    first_seen_at=observed_at,
                    last_seen_at=observed_at,
                )
                session.add(finding)
                await session.flush()
                session.add(
                    FindingEvent(
                        organization_id=organization_id,
                        finding_id=finding.id,
                        scan_job_id=scan_id,
                        event_type="detected",
                        actor_user_id=actor_user_id,
                        previous_status=None,
                        new_status="open",
                        note="Imported from authorized external security report.",
                    )
                )

    domain = (
        await session.execute(
            select(Domain).where(
                Domain.organization_id == organization_id,
                Domain.id == domain_id,
            )
        )
    ).scalar_one_or_none()
    if domain is not None:
        domain.last_security_score = score

    await session.flush()
    return len(items)
