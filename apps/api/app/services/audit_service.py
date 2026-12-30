"""Tenant-scoped Immutable Compliance Audit Log query service (admin+, INV-02)."""

from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import audit_repo
from app.db.session import get_db
from app.schemas.audit import AuditLogItem, AuditLogListResponse


class AuditService:
    """Queries append-only compliance audit logs strictly scoped to the caller's organization."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_audit_logs(
        self,
        auth: AuthContext,
        *,
        action: str | None = None,
        resource_type: str | None = None,
        cursor: UUID | None = None,
        limit: int = 25,
    ) -> AuditLogListResponse:
        """Fetch paginated audit logs and distinct action facets under GUC RLS."""
        rows, next_cursor = await audit_repo.list_audit_logs(
            self._session,
            auth.organization_id,
            action=action,
            resource_type=resource_type,
            cursor=cursor,
            limit=limit,
        )
        distinct_actions = await audit_repo.list_distinct_audit_actions(
            self._session,
            auth.organization_id,
        )
        items = [
            AuditLogItem(
                id=row.id,
                actor_user_id=row.actor_user_id,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                metadata=dict(row.event_metadata or {}),
                ip_address=str(row.ip_address) if row.ip_address is not None else None,
                created_at=row.created_at,
            )
            for row in rows
        ]
        return AuditLogListResponse(
            items=items,
            next_cursor=next_cursor,
            distinct_actions=distinct_actions,
        )


def get_audit_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> AuditService:
    """FastAPI dependency assembling AuditService (keeps api/v1 free of SQLAlchemy)."""
    return AuditService(session=session)
