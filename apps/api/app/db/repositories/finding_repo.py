"""Tenant-scoped findings browsing, event timeline, and triage status repository (INV-02)."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails.redactor import redact_text
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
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
    assigned_to_user_id: UUID | None = None,
    unassigned_only: bool = False,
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
    if unassigned_only:
        stmt = stmt.where(Finding.assigned_to_user_id.is_(None))
    elif assigned_to_user_id is not None:
        stmt = stmt.where(Finding.assigned_to_user_id == assigned_to_user_id)
    if cursor is not None:
        stmt = stmt.where(Finding.last_seen_at < cursor)
    stmt = stmt.order_by(Finding.last_seen_at.desc(), Finding.id.desc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def list_findings_for_org(
    session: AsyncSession,
    organization_id: UUID,
    *,
    domain_id: UUID | None = None,
    severity: str | None = None,
    status: str | None = None,
    assigned_to_user_id: UUID | None = None,
    unassigned_only: bool = False,
    cursor: datetime | None = None,
    limit: int = 25,
) -> list[Finding]:
    """List findings across organization_id with domain, severity, status, and assignee filters."""
    stmt = select(Finding).where(Finding.organization_id == organization_id)
    if domain_id is not None:
        stmt = stmt.where(Finding.domain_id == domain_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    if unassigned_only:
        stmt = stmt.where(Finding.assigned_to_user_id.is_(None))
    elif assigned_to_user_id is not None:
        stmt = stmt.where(Finding.assigned_to_user_id == assigned_to_user_id)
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


async def update_finding_assignee(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    *,
    assigned_to_user_id: UUID | None,
) -> tuple[Finding, UUID | None] | None:
    """Row-lock finding and update assigned_to_user_id, returning (finding, previous_assignee)."""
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

    previous_assignee = finding.assigned_to_user_id
    finding.assigned_to_user_id = assigned_to_user_id
    await session.flush()
    await session.refresh(finding)
    return (finding, previous_assignee)


async def list_finding_comments(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    *,
    limit: int = 100,
) -> tuple[list[FindingComment], int]:
    """Return chronological comments (oldest-first, capped at limit) and total count."""
    count_stmt = select(func.count(FindingComment.id)).where(
        FindingComment.organization_id == organization_id,
        FindingComment.finding_id == finding_id,
    )
    total = int((await session.execute(count_stmt)).scalar_one())

    items_stmt = (
        select(FindingComment)
        .where(
            FindingComment.organization_id == organization_id,
            FindingComment.finding_id == finding_id,
        )
        .order_by(FindingComment.created_at.asc(), FindingComment.id.asc())
        .limit(limit)
    )
    items = list((await session.execute(items_stmt)).scalars().all())
    return (items, total)


async def create_finding_comment(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    *,
    author_user_id: UUID,
    body: str,
) -> FindingComment:
    """Insert a new tenant-scoped remediation comment on a finding."""
    comment = FindingComment(
        organization_id=organization_id,
        finding_id=finding_id,
        author_user_id=author_user_id,
        body=body,
    )
    session.add(comment)
    await session.flush()
    await session.refresh(comment)
    return comment


async def get_finding_comment(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    comment_id: UUID,
) -> FindingComment | None:
    """Fetch a single remediation comment strictly scoped to (organization_id, finding_id)."""
    stmt = select(FindingComment).where(
        FindingComment.organization_id == organization_id,
        FindingComment.finding_id == finding_id,
        FindingComment.id == comment_id,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def delete_finding_comment(
    session: AsyncSession,
    organization_id: UUID,
    finding_id: UUID,
    comment_id: UUID,
) -> bool:
    """Delete a remediation comment strictly scoped to (organization_id, finding_id)."""
    stmt = (
        delete(FindingComment)
        .where(
            FindingComment.organization_id == organization_id,
            FindingComment.finding_id == finding_id,
            FindingComment.id == comment_id,
        )
        .returning(FindingComment.id)
    )
    deleted_id = (await session.execute(stmt)).scalar_one_or_none()
    return deleted_id is not None
