"""Append-only audit log repository (INV-02 & INV-06)."""

import ipaddress
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails.redactor import redact_dict
from app.models.audit_log import AuditLog


def _normalize_inet(ip_address: str | None) -> str | None:
    if ip_address is None:
        return None
    stripped = ip_address.strip()
    if not stripped:
        return None
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return None


async def create_audit_log(
    session: AsyncSession,
    organization_id: UUID,
    *,
    actor_user_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID | None,
    metadata: dict[str, Any],
    ip_address: str | None,
) -> AuditLog:
    """Append an immutable audit log entry scoped to organization_id."""
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        event_metadata=redact_dict(metadata),
        ip_address=_normalize_inet(ip_address),
    )
    session.add(entry)
    await session.flush()
    return entry


async def list_audit_logs(
    session: AsyncSession,
    organization_id: UUID,
    *,
    action: str | None = None,
    resource_type: str | None = None,
    cursor: UUID | None = None,
    limit: int = 25,
) -> tuple[list[AuditLog], UUID | None]:
    """List tenant-scoped audit logs ordered newest-first with stable UUID keyset pagination."""
    stmt = select(AuditLog).where(AuditLog.organization_id == organization_id)
    if action is not None and action.strip():
        stmt = stmt.where(AuditLog.action == action.strip())
    if resource_type is not None and resource_type.strip():
        stmt = stmt.where(AuditLog.resource_type == resource_type.strip())

    if cursor is not None:
        anchor_row = (
            await session.execute(
                select(AuditLog.created_at, AuditLog.id).where(
                    AuditLog.organization_id == organization_id,
                    AuditLog.id == cursor,
                )
            )
        ).first()
        if anchor_row is None:
            return ([], None)
        anchor_ts, anchor_id = anchor_row[0], anchor_row[1]
        stmt = stmt.where(
            or_(
                AuditLog.created_at < anchor_ts,
                and_(AuditLog.created_at == anchor_ts, AuditLog.id < anchor_id),
            )
        )

    stmt = stmt.order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(limit + 1)
    rows = list((await session.execute(stmt)).scalars().all())
    if len(rows) > limit:
        page = rows[:limit]
        return (page, page[-1].id)
    return (rows, None)


async def list_distinct_audit_actions(
    session: AsyncSession,
    organization_id: UUID,
) -> list[str]:
    """Return sorted distinct audit action identifiers scoped strictly to organization_id."""
    stmt = (
        select(AuditLog.action)
        .where(AuditLog.organization_id == organization_id)
        .distinct()
        .order_by(AuditLog.action.asc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [str(val) for val in rows]


async def find_scan_id_by_idempotency_key(
    session: AsyncSession,
    organization_id: UUID,
    idempotency_key: str,
) -> UUID | None:
    """Return the existing scan_job_id recorded for (organization_id, idempotency_key)."""
    stmt = (
        select(AuditLog.resource_id)
        .where(
            AuditLog.organization_id == organization_id,
            AuditLog.action == "scan.triggered",
            AuditLog.resource_type == "scan_job",
            AuditLog.resource_id.is_not(None),
            AuditLog.event_metadata["idempotency_key"].astext == idempotency_key,
        )
        .order_by(desc(AuditLog.created_at))
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()
