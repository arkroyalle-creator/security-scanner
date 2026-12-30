"""Tenant-scoped Findings browsing, collaboration, and triage workflow service."""

import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.guardrails.redactor import redact_text
from app.db.repositories import audit_repo, domain_repo, finding_repo, member_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.finding_event import FindingEvent
from app.services.exceptions import (
    DomainNotFoundError,
    FindingCommentNotFoundError,
    FindingNotFoundError,
    ForbiddenError,
    ValidationRuleError,
)

TriageableFindingStatus = Literal["open", "acknowledged", "false_positive", "accepted_risk"]

_RATIONALE_REQUIRED_STATUSES = frozenset({"accepted_risk", "false_positive"})
_MIN_RATIONALE_LENGTH = 3
_MAX_RISK_ACCEPTANCE_DAYS = 365
_MAX_COMMENT_LENGTH = 2000
_MAX_COMMENTS_PER_FINDING = 100
_DANGEROUS_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)


def _parse_assigned_to_filter(
    assigned_to: str | None,
    *,
    auth: AuthContext,
) -> tuple[UUID | None, bool]:
    """Parse assigned_to query filter ('me', 'unassigned', or UUID) into repo arguments."""
    if assigned_to is None:
        return (None, False)
    normalized = assigned_to.strip()
    if normalized == "me":
        if auth.user_id is None:
            raise ValidationRuleError(
                "Filter 'assigned_to=me' requires human user authentication.",
            )
        return (auth.user_id, False)
    if normalized == "unassigned":
        return (None, True)
    try:
        return (UUID(normalized), False)
    except ValueError as exc:
        raise ValidationRuleError(
            "Invalid 'assigned_to' filter. Expected 'me', 'unassigned', or a valid UUID.",
        ) from exc


def _sanitize_comment_body(raw_body: str) -> str:
    """Strip dangerous control/BiDi characters, reject blank content, and scrub secrets (INV-06)."""
    stripped_controls = _DANGEROUS_CONTROL_AND_BIDI_RE.sub("", raw_body).strip()
    if not stripped_controls:
        raise ValidationRuleError("Comment body cannot be blank.")
    scrubbed = redact_text(stripped_controls, max_length=_MAX_COMMENT_LENGTH).strip()
    if not scrubbed:
        raise ValidationRuleError("Comment body cannot be blank.")
    return scrubbed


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
        assigned_to: str | None = None,
        cursor: datetime | None = None,
        limit: int = 25,
    ) -> tuple[list[Finding], datetime | None]:
        """List findings for a tenant-owned domain using last_seen_at cursor pagination."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        assigned_user_id, unassigned_only = _parse_assigned_to_filter(
            assigned_to,
            auth=auth,
        )
        rows = await finding_repo.list_findings_for_domain(
            self._session,
            auth.organization_id,
            domain_id,
            severity=severity,
            status=status,
            assigned_to_user_id=assigned_user_id,
            unassigned_only=unassigned_only,
            cursor=cursor,
            limit=limit + 1,
        )
        if len(rows) > limit:
            page = rows[:limit]
            return (page, page[-1].last_seen_at)
        return (rows, None)

    async def list_org_findings(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID | None = None,
        severity: str | None = None,
        status: str | None = None,
        assigned_to: str | None = None,
        cursor: datetime | None = None,
        limit: int = 25,
    ) -> tuple[list[Finding], datetime | None]:
        """List findings across an organization with optional domain and assignee filters."""
        if domain_id is not None:
            domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
            if domain is None:
                raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        assigned_user_id, unassigned_only = _parse_assigned_to_filter(
            assigned_to,
            auth=auth,
        )
        rows = await finding_repo.list_findings_for_org(
            self._session,
            auth.organization_id,
            domain_id=domain_id,
            severity=severity,
            status=status,
            assigned_to_user_id=assigned_user_id,
            unassigned_only=unassigned_only,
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

    async def assign_finding(
        self,
        auth: AuthContext,
        finding_id: UUID,
        *,
        assigned_to_user_id: UUID | None,
        ip_address: str | None = None,
    ) -> Finding:
        """Assign or unassign a finding after verifying target user belongs to organization."""
        existing = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if existing is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        if assigned_to_user_id is not None:
            member = await member_repo.get_org_member_by_user(
                self._session,
                auth.organization_id,
                assigned_to_user_id,
            )
            if member is None:
                raise ValidationRuleError("Assignee must be a member of this organization.")

        updated = await finding_repo.update_finding_assignee(
            self._session,
            auth.organization_id,
            finding_id,
            assigned_to_user_id=assigned_to_user_id,
        )
        if updated is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        finding, previous_assignee = updated
        action = "finding.assigned" if assigned_to_user_id is not None else "finding.unassigned"
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action=action,
            resource_type="finding",
            resource_id=finding.id,
            metadata={
                "finding_id": str(finding.id),
                "old_assignee": str(previous_assignee) if previous_assignee is not None else None,
                "new_assignee": (
                    str(assigned_to_user_id) if assigned_to_user_id is not None else None
                ),
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return finding

    async def list_finding_comments(
        self,
        auth: AuthContext,
        finding_id: UUID,
    ) -> tuple[list[FindingComment], int]:
        """List chronological remediation comments for a tenant-scoped finding."""
        finding = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if finding is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")
        return await finding_repo.list_finding_comments(
            self._session,
            auth.organization_id,
            finding_id,
            limit=_MAX_COMMENTS_PER_FINDING,
        )

    async def create_finding_comment(
        self,
        auth: AuthContext,
        finding_id: UUID,
        *,
        body: str,
        ip_address: str | None = None,
    ) -> FindingComment:
        """Create an INV-06 secret-scrubbed remediation comment with immutable audit logging."""
        if auth.user_id is None:
            raise ForbiddenError("Human user identity is required to post remediation comments.")

        finding = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if finding is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        sanitized_body = _sanitize_comment_body(body)
        comment = await finding_repo.create_finding_comment(
            self._session,
            auth.organization_id,
            finding_id,
            author_user_id=auth.user_id,
            body=sanitized_body,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="finding.comment_created",
            resource_type="finding_comment",
            resource_id=comment.id,
            metadata={
                "finding_id": str(finding_id),
                "comment_id": str(comment.id),
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return comment

    async def delete_finding_comment(
        self,
        auth: AuthContext,
        finding_id: UUID,
        comment_id: UUID,
        *,
        ip_address: str | None = None,
    ) -> None:
        """Delete a remediation comment if caller is its author or an org admin/owner."""
        finding = await finding_repo.get_finding(self._session, auth.organization_id, finding_id)
        if finding is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        comment = await finding_repo.get_finding_comment(
            self._session,
            auth.organization_id,
            finding_id,
            comment_id,
        )
        if comment is None:
            raise FindingCommentNotFoundError(f"Comment '{comment_id}' not found.")

        is_author = auth.user_id is not None and comment.author_user_id == auth.user_id
        is_admin_or_owner = auth.role in ("owner", "admin")
        if not (is_author or is_admin_or_owner):
            raise ForbiddenError(
                "Only the comment author or an organization admin/owner may delete this comment.",
            )

        deleted = await finding_repo.delete_finding_comment(
            self._session,
            auth.organization_id,
            finding_id,
            comment_id,
        )
        if not deleted:
            raise FindingCommentNotFoundError(f"Comment '{comment_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="finding.comment_deleted",
            resource_type="finding_comment",
            resource_id=comment_id,
            metadata={
                "finding_id": str(finding_id),
                "comment_id": str(comment_id),
            },
            ip_address=ip_address,
        )
        await self._session.commit()


def get_finding_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> FindingService:
    """FastAPI dependency assembling FindingService (keeps api/v1 free of SQLAlchemy)."""
    return FindingService(session=session)
