"""Injectable ARQ scan job queue client and FastAPI dependency (INV-03)."""

from typing import Protocol, runtime_checkable
from uuid import UUID

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from fastapi import Request

from app.core.config import Settings


@runtime_checkable
class ScanQueueProtocol(Protocol):
    """Injectable async queue protocol decoupling scan orchestration from ARQ/Redis."""

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: UUID,
        organization_id: UUID,
        domain_id: UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        """Enqueue a scan job and return its queue job identifier."""

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: UUID,
        organization_id: UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        """Enqueue an idempotent tenant purge job (INV-11) and return its job ID."""


class ArqScanQueue:
    """ARQ-backed async Redis job queue for dispatching scanner worker tasks."""

    def __init__(self, pool: ArqRedis) -> None:
        self._pool = pool

    @classmethod
    async def create(cls, settings: Settings) -> "ArqScanQueue":
        redis_settings = RedisSettings.from_dsn(str(settings.redis_url))
        pool = await create_pool(redis_settings)
        return cls(pool)

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: UUID,
        organization_id: UUID,
        domain_id: UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        job = await self._pool.enqueue_job(
            "run_scan_job",
            scan_job_id=str(scan_job_id),
            organization_id=str(organization_id),
            domain_id=str(domain_id),
            _job_id=str(scan_job_id),
            _queue_name=queue_name,
        )
        if job is None:
            raise RuntimeError(f"ARQ returned None when enqueueing scan job {scan_job_id}")
        return str(job.job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: UUID,
        organization_id: UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        job = await self._pool.enqueue_job(
            "run_org_purge_job",
            purge_job_id=str(purge_job_id),
            organization_id=str(organization_id),
            _job_id=f"purge:{purge_job_id}",
            _queue_name=queue_name,
        )
        if job is None:
            raise RuntimeError(f"ARQ returned None when enqueueing purge job {purge_job_id}")
        return str(job.job_id)

    async def close(self) -> None:
        await self._pool.aclose()


def get_scan_queue(request: Request) -> ScanQueueProtocol:
    """FastAPI dependency returning the app-scoped scan job queue."""
    queue = getattr(request.app.state, "scan_queue", None)
    if not isinstance(queue, ScanQueueProtocol):
        raise RuntimeError("Scan queue is not initialized on app.state")
    return queue
