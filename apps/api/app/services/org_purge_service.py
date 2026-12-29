"""Owner-only idempotent tenant purge orchestration service (INV-11 / §9.2)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.logging import get_logger
from app.core.queue import ScanQueueProtocol, get_scan_queue
from app.core.rate_limit import ServiceUnavailableError
from app.db.repositories import audit_repo, org_purge_repo
from app.db.session import get_db
from app.models.org_purge_job import OrgPurgeJob
from app.services.exceptions import OrganizationNotFoundError

logger = get_logger(__name__)


class OrgPurgeService:
    """Coordinates idempotent multi-store tenant erasure requests (INV-11)."""

    def __init__(self, session: AsyncSession, queue: ScanQueueProtocol) -> None:
        self._session = session
        self._queue = queue

    async def request_org_purge(
        self,
        auth: AuthContext,
        *,
        ip_address: str | None,
    ) -> tuple[OrgPurgeJob, datetime]:
        """Mark org for purge, create idempotent org_purge_jobs row, audit, and enqueue worker."""
        now = datetime.now(UTC)
        org = await org_purge_repo.mark_org_purge_requested(
            self._session,
            auth.organization_id,
            requested_at=now,
        )
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        idempotency_key = f"purge:{auth.organization_id}"
        purge_job, _created = await org_purge_repo.get_or_create_purge_job(
            self._session,
            auth.organization_id,
            requested_by=auth.user_id,
            idempotency_key=idempotency_key,
        )

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="org.purge_requested",
            resource_type="organization",
            resource_id=auth.organization_id,
            metadata={
                "purge_job_id": str(purge_job.id),
                "idempotency_key": idempotency_key,
                "state": purge_job.state,
            },
            ip_address=ip_address,
        )
        await self._session.commit()

        try:
            await self._queue.enqueue_org_purge_job(
                purge_job_id=purge_job.id,
                organization_id=auth.organization_id,
            )
        except Exception as exc:
            logger.error(
                "org_purge_enqueue_failed",
                organization_id=str(auth.organization_id),
                purge_job_id=str(purge_job.id),
                error_type=type(exc).__name__,
            )
            raise ServiceUnavailableError(
                "Purge request recorded, but background worker queue is unavailable.",
            ) from exc

        requested_at = org.purge_requested_at if org.purge_requested_at is not None else now
        return (purge_job, requested_at)


def get_org_purge_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    queue: Annotated[ScanQueueProtocol, Depends(get_scan_queue)],
) -> OrgPurgeService:
    """FastAPI dependency assembling OrgPurgeService (keeps api/v1 free of SQLAlchemy)."""
    return OrgPurgeService(session=session, queue=queue)
