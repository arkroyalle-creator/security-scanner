"""Tenant-scoped Findings browsing, detail inspection, and single/bulk triage workflow service."""

from datetime import UTC, datetime, timedelta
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
from app.services.exceptions import (
    DomainNotFoundError,
    FindingNotFoundError,
    ValidationRuleError,
)

TriageableFindingStatus = Literal["open", "acknowledged", "false_positive", "accepted_risk"]

_RATIONALE_REQUIRED_STATUSES = frozenset({"accepted_risk", "false_positive"})
_MIN_RATIONALE_LENGTH = 3
_MAX_RISK_ACCEPTANCE_DAYS = 365


def _validate_triage_inputs(
    *,
    new_status: TriageableFindingStatus,
    reason: str | None,
    note: str | None,
    risk_accepted_until: datetime | None,
) -> tuple[str | None, str | None, datetime | None]:
    """Validate triage rationale and time-bound risk acceptance bounds (UTC)."""
    raw_reason = reason.strip() if reason and reason.strip() else None
    raw_note = note.strip() if note and note.strip() else None
    effective_rationale = raw_reason if raw_reason is not None else raw_note

    if new_status in _RATIONALE_REQUIRED_STATUSES and (
        effective_rationale is None or len(effective_rationale) < _MIN_RATIONALE_LENGTH
    ):
        raise ValidationRuleError(
            f"A reason of at least {_MIN_RATIONALE_LENGTH} characters is required when "
            f"setting finding status to '{new_status}'.",
        )

    normalized_expiry: datetime | None = None
    if risk_accepted_until is not None:
        if new_status != "accepted_risk":
            raise ValidationRuleError(
                "risk_accepted_until is only valid when target status is 'accepted_risk'.",
            )
        normalized_expiry = (
            risk_accepted_until.replace(tzinfo=UTC)
            if risk_accepted_until.tzinfo is None
            else risk_accepted_until.astimezone(UTC)
        )
        now_utc = datetime.now(UTC)
        if normalized_expiry <= now_utc:
            raise ValidationRuleError(
                "risk_accepted_until must be strictly in the future (UTC).",
            )
        if normalized_expiry > now_utc + timedelta(days=_MAX_RISK_ACCEPTANCE_DAYS):
            raise ValidationRuleError(
                f"risk_accepted_until cannot exceed {_MAX_RISK_ACCEPTANCE_DAYS} days "
                "in the future.",
            )

    sanitized_note = (
        redact_text(raw_note, max_length=1000)
        if raw_note is not None
        else (redact_text(raw_reason, max_length=500) if raw_reason is not None else None)
    )
    sanitized_reason = (
        redact_text(effective_rationale, max_length=500)
        if effective_rationale is not None
        else None
    )
    return (sanitized_note, sanitized_reason, normalized_expiry)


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
        reason: str | None = None,
        risk_accepted_until: datetime | None = None,
        ip_address: str | None = None,
    ) -> tuple[Finding, FindingEvent]:
        """Update human triage status, record FindingEvent, and write immutable audit log."""
        existing = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if existing is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        sanitized_note, sanitized_reason, normalized_expiry = _validate_triage_inputs(
            new_status=new_status,
            reason=reason,
            note=note,
            risk_accepted_until=risk_accepted_until,
        )

        updated = await finding_repo.update_finding_status(
            self._session,
            auth.organization_id,
            finding_id,
            new_status=new_status,
            actor_user_id=auth.user_id,
            note=sanitized_note,
            suppression_reason=sanitized_reason,
            risk_accepted_until=normalized_expiry,
        )
        if updated is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        finding, event = updated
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
                "note": sanitized_note or "",
                "reason": sanitized_reason,
                "risk_accepted_until": (
                    normalized_expiry.isoformat() if normalized_expiry is not None else None
                ),
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return (finding, event)

    async def bulk_triage_findings(
        self,
        auth: AuthContext,
        *,
        finding_ids: list[UUID],
        new_status: TriageableFindingStatus,
        reason: str | None = None,
        note: str | None = None,
        risk_accepted_until: datetime | None = None,
        ip_address: str | None = None,
    ) -> tuple[list[UUID], str | None, datetime | None]:
        """Atomically triage multiple tenant findings (all-or-nothing) with audit trail."""
        unique_ids = list(dict.fromkeys(finding_ids))
        _sanitized_note, sanitized_reason, normalized_expiry = _validate_triage_inputs(
            new_status=new_status,
            reason=reason,
            note=note,
            risk_accepted_until=risk_accepted_until,
        )

        updated_rows = await finding_repo.bulk_update_finding_statuses(
            self._session,
            auth.organization_id,
            unique_ids,
            new_status=new_status,
            actor_user_id=auth.user_id,
            suppression_reason=sanitized_reason,
            risk_accepted_until=normalized_expiry,
        )
        if updated_rows is None:
            await self._session.rollback()
            raise FindingNotFoundError(
                "One or more requested findings were not found in this organization.",
            )

        effective_reason = (
            sanitized_reason if new_status in _RATIONALE_REQUIRED_STATUSES else None
        )
        effective_expiry = normalized_expiry if new_status == "accepted_risk" else None

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="finding.bulk_triaged",
            resource_type="finding",
            resource_id=None,
            metadata={
                "count": len(unique_ids),
                "status": new_status,
                "risk_accepted_until": (
                    effective_expiry.isoformat() if effective_expiry is not None else None
                ),
                "reason": effective_reason,
                "finding_ids": [str(fid) for fid in unique_ids],
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return (unique_ids, effective_reason, effective_expiry)


def get_finding_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> FindingService:
    """FastAPI dependency assembling FindingService (keeps api/v1 free of SQLAlchemy)."""
    return FindingService(session=session)
