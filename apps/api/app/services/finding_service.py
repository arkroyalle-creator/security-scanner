"""Tenant-scoped Findings browsing, detail inspection, and human triage workflow service."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.guardrails.redactor import redact_text
from app.db.repositories import audit_repo, domain_repo, finding_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.models.finding_event import FindingEvent
from app.services.exceptions import DomainNotFoundError, FindingNotFoundError

TriageableFindingStatus = Literal["open", "acknowledged", "false_positive", "accepted_risk"]


class FindingService:
    """Coordinates tenant-scoped findings listing, detail/events lookup, and audited triage."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_domain_findings(
        self,
        auth: AuthContext,
        domain_id: UUID,
        *,
        severity: str | None = None,
        status: str | None = None,
        cursor: datetime | None = None,
        limit: int = 25,
    ) -> tuple[list[Finding], datetime | None]:
        """List findings for a tenant-owned domain using last_seen_at cursor pagination."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        rows = await finding_repo.list_findings_for_domain(
            self._session,
            auth.organization_id,
            domain_id,
            severity=severity,
            status=status,
            cursor=cursor,
            limit=limit + 1,
        )
        if len(rows) > limit:
            page = rows[:limit]
            return (page, page[-1].last_seen_at)
        return (rows, None)

    async def get_finding_detail(
        self,
        auth: AuthContext,
        finding_id: UUID,
    ) -> tuple[Finding, list[FindingEvent]]:
        """Return a tenant-scoped finding alongside its event timeline."""
        finding = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if finding is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")
        events = await finding_repo.list_finding_events(
            self._session,
            auth.organization_id,
            finding_id,
        )
        return (finding, events)

    async def triage_finding(
        self,
        auth: AuthContext,
        finding_id: UUID,
        *,
        new_status: TriageableFindingStatus,
        note: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[Finding, FindingEvent]:
        """Update human triage status, record FindingEvent, and write immutable audit log."""
        updated = await finding_repo.update_finding_status(
            self._session,
            auth.organization_id,
            finding_id,
            new_status=new_status,
            actor_user_id=auth.user_id,
            note=note,
        )
        if updated is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        finding, event = updated
        sanitized_note = redact_text(note.strip(), max_length=1000) if note and note.strip() else ""
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="finding.status_changed",
            resource_type="finding",
            resource_id=finding.id,
            metadata={
                "domain_id": str(finding.domain_id),
                "previous_status": event.previous_status,
                "new_status": new_status,
                "note": sanitized_note,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return (finding, event)


def get_finding_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> FindingService:
    """FastAPI dependency assembling FindingService (keeps api/v1 free of SQLAlchemy)."""
    return FindingService(session=session)
