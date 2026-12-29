"""Append-only audit log repository (INV-02 & INV-06)."""

import ipaddress
from typing import Any
from uuid import UUID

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
