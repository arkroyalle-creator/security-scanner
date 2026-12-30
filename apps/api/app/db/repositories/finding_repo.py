"""Tenant-scoped findings browsing, event timeline, and triage status repository (INV-02)."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import case, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails.redactor import redact_text
from app.models.finding import Finding
from app.models.finding_event import FindingEvent

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


async def list_findings_for_domain(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    severity: str | None = None,
    status: str | None = None,
    cursor: datetime | None = None,
    limit: int = 25,
) -> list[Finding]:
    """List findings for domain_id scoped to organization_id, ordered by last_seen_at DESC."""
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.domain_id == domain_id,
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    if cursor is not None:
        stmt = stmt.where(Finding.last_seen_at < cursor)
    stmt = stmt.order_by(Finding.last_seen_at.desc(), Finding.id.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def list_findings_for_export(
    session: AsyncSession,
    organization_id: UUID,
    domain_id: UUID,
    *,
    severity: str | None = None,
    status: str | None = None,
    limit: int = 2000,
) -> list[Finding]:
    """List bounded findings for bulk export ordered by severity priority then last_seen_at DESC."""
    severity_rank = case(_SEVERITY_ORDER, value=Finding.severity, else_=5)
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.domain_id == domain_id,
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    stmt = stmt.order_by(
        severity_rank.asc(),
        Finding.last_seen_at.desc(),
        Finding.id.desc(),
    ).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def get_finding(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
) -> Finding | None:
    """Fetch a single finding strictly scoped to organization_id."""
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.id == finding_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_finding_events(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    *,
    limit: int = 50,
) -> list[FindingEvent]:
    """Return chronological event timeline (newest first) for a tenant-scoped finding."""
    stmt = (
        select(FindingEvent)
        .where(
            FindingEvent.organization_id == organization_id,
            FindingEvent.finding_id == finding_id,
        )
        .order_by(FindingEvent.created_at.desc(), FindingEvent.id.desc())
        .limit(limit)
    )
    return list((await session.execute(stmt)).scalars().all())


async def update_finding_status(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    *,
    new_status: str,
    actor_user_id: UUID | None,
    note: str | None = None,
    suppression_reason: str | None = None,
    risk_accepted_until: datetime | None = None,
) -> tuple[Finding, FindingEvent] | None:
    """Row-lock finding, update status/suppression/expiry, and append FindingEvent."""
    stmt = (
        select(Finding)
        .where(
            Finding.organization_id == organization_id,
            Finding.id == finding_id,
        )
        .with_for_update()
    )
    finding = (await session.execute(stmt)).scalar_one_or_none()
    if finding is None:
        return None

    previous_status = finding.status
    finding.status = new_status
    now_utc = datetime.now(UTC)
    if new_status == "fixed":
        finding.resolved_at = now_utc
    elif previous_status == "fixed" and new_status != "fixed":
        finding.resolved_at = None

    raw_note = note if (note and note.strip()) else suppression_reason
    sanitized_note = (
        redact_text(raw_note.strip(), max_length=1000)
        if raw_note and raw_note.strip()
        else None
    )
    sanitized_reason = (
        redact_text(suppression_reason.strip(), max_length=500)
        if suppression_reason and suppression_reason.strip()
        else None
    )

    if new_status == "accepted_risk":
        finding.risk_accepted_until = risk_accepted_until
        finding.suppression_reason = sanitized_reason
    elif new_status == "false_positive":
        finding.risk_accepted_until = None
        finding.suppression_reason = sanitized_reason
    else:
        finding.risk_accepted_until = None
        finding.suppression_reason = None

    event = FindingEvent(
        organization_id=organization_id,
        finding_id=finding.id,
        scan_job_id=finding.last_scan_id,
        event_type="status_changed",
        actor_user_id=actor_user_id,
        previous_status=previous_status,
        new_status=new_status,
        note=sanitized_note,
    )
    session.add(event)
    await session.flush()
    await session.refresh(finding)
    await session.refresh(event)
    return (finding, event)


async def bulk_update_finding_statuses(
    session: AsyncSession,
    organization_id: UUID,
    finding_ids: list[UUID],
    *,
    new_status: str,
    actor_user_id: UUID | None,
    suppression_reason: str | None = None,
    risk_accepted_until: datetime | None = None,
) -> list[Finding] | None:
    """Atomically lock and update all finding_ids for organization_id (all-or-nothing)."""
    if not finding_ids:
        return []

    stmt = (
        select(Finding)
        .where(
            Finding.organization_id == organization_id,
            Finding.id.in_(finding_ids),
        )
        .with_for_update()
    )
    found = list((await session.execute(stmt)).scalars().all())
    if len(found) != len(finding_ids):
        return None

    by_id = {item.id: item for item in found}
    ordered = [by_id[fid] for fid in finding_ids]

    now_utc = datetime.now(UTC)
    sanitized_reason = (
        redact_text(suppression_reason.strip(), max_length=500)
        if suppression_reason and suppression_reason.strip()
        else None
    )
    target_expiry = risk_accepted_until if new_status == "accepted_risk" else None
    target_reason = (
        sanitized_reason if new_status in ("accepted_risk", "false_positive") else None
    )

    for finding in ordered:
        previous_status = finding.status
        previous_expiry = finding.risk_accepted_until
        status_or_expiry_changed = (
            previous_status != new_status
            or previous_expiry != target_expiry
            or finding.suppression_reason != target_reason
        )

        finding.status = new_status
        if new_status == "fixed":
            finding.resolved_at = now_utc
        elif previous_status == "fixed" and new_status != "fixed":
            finding.resolved_at = None

        finding.risk_accepted_until = target_expiry
        finding.suppression_reason = target_reason

        if status_or_expiry_changed:
            session.add(
                FindingEvent(
                    organization_id=organization_id,
                    finding_id=finding.id,
                    scan_job_id=finding.last_scan_id,
                    event_type="status_changed",
                    actor_user_id=actor_user_id,
                    previous_status=previous_status,
                    new_status=new_status,
                    note=sanitized_reason,
                )
            )

    await session.flush()
    return ordered
