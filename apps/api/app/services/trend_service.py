"""Tenant-scoped Domain Security Score Trends & Diff Analytics service."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import domain_repo, trend_repo
from app.db.session import get_db
from app.schemas.trend import DomainTrendsResponse, SeverityBreakdown, TrendPoint
from app.services.exceptions import DomainNotFoundError


def _extract_non_neg_int(summary: dict[str, Any], *keys: str) -> int:
    for key in keys:
        raw = summary.get(key)
        if raw is None:
            continue
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            continue
    return 0


class TrendService:
    """Builds chronological score trajectories, deltas, and open severity breakdowns."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_domain_trends(
        self,
        auth: AuthContext,
        domain_id: UUID,
        *,
        limit: int = 12,
    ) -> DomainTrendsResponse:
        """Verify domain ownership and return chronological completed scan trend points."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        jobs, prior_score, total_completed = await trend_repo.list_domain_score_trends(
            self._session,
            auth.organization_id,
            domain_id,
            limit=limit,
        )
        open_counts = await trend_repo.get_open_severity_breakdown(
            self._session,
            auth.organization_id,
            domain_id,
        )

        points: list[TrendPoint] = []
        previous_score: int | None = prior_score
        for job in jobs:
            if job.score is None:
                continue
            current = int(job.score)
            delta = (current - previous_score) if previous_score is not None else 0
            previous_score = current

            summary = job.findings_summary if isinstance(job.findings_summary, dict) else {}
            completed_ts = job.completed_at if job.completed_at is not None else job.created_at

            points.append(
                TrendPoint(
                    scan_job_id=job.id,
                    completed_at=completed_ts,
                    trigger_type=job.trigger_type,
                    security_score=current,
                    score_delta=delta,
                    new_findings=_extract_non_neg_int(summary, "new_findings", "detected"),
                    fixed_findings=_extract_non_neg_int(summary, "fixed_findings", "resolved"),
                    persisting_findings=_extract_non_neg_int(
                        summary,
                        "persisting_findings",
                        "persisting",
                    ),
                    reopened_findings=_extract_non_neg_int(
                        summary,
                        "reopened_findings",
                        "reopened",
                    ),
                )
            )

        current_score = points[-1].security_score if points else None
        latest_delta = points[-1].score_delta if points else None

        return DomainTrendsResponse(
            domain_id=domain.id,
            hostname=domain.hostname,
            current_score=current_score,
            latest_delta=latest_delta,
            total_completed_scans=total_completed,
            open_severity_breakdown=SeverityBreakdown(**open_counts),
            points=points,
        )


def get_trend_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TrendService:
    """FastAPI dependency assembling TrendService (keeps api/v1 free of SQLAlchemy)."""
    return TrendService(session=session)
