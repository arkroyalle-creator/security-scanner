"""Global queue-flood circuit breaker protecting fast and deep Redis ARQ queues (§7.3)."""

from typing import Any, Literal

from app.core.logging import get_logger
from app.core.metrics import PrometheusMetricsRegistry, read_queue_depth

logger = get_logger(__name__)

QueueLabel = Literal["fast", "deep"]


class QueueCircuitBreakerOpenError(Exception):
    """Raised when a target Redis ARQ queue depth meets or exceeds max_queue_depth."""

    def __init__(
        self,
        *,
        queue_name: str,
        current_depth: int,
        max_depth: int,
        retry_after_seconds: int = 60,
    ) -> None:
        self.queue_name = queue_name
        self.current_depth = current_depth
        self.max_depth = max_depth
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Queue '{queue_name}' is overloaded ({current_depth}/{max_depth} pending jobs). "
            f"Retry after {retry_after_seconds} seconds.",
        )


def _normalize_queue_target(queue_name: str) -> tuple[QueueLabel, str]:
    clean = queue_name.removeprefix("queue:").strip().lower()
    if clean == "deep":
        return ("deep", "queue:deep")
    return ("fast", "queue:fast")


async def assert_queue_capacity(
    redis_client: Any,
    *,
    queue_name: str,
    max_depth: int,
    retry_after_seconds: int = 60,
    metrics: PrometheusMetricsRegistry | None = None,
) -> int:
    """Verify live Redis ARQ queue depth is below max_depth, tripping breaker on flood."""
    queue_label, redis_key = _normalize_queue_target(queue_name)
    current_depth = await read_queue_depth(redis_client, redis_key)

    if current_depth >= max_depth:
        if metrics is not None:
            metrics.record_circuit_breaker_trip(queue_label)
        logger.warning(
            "queue_circuit_breaker_open",
            queue=queue_label,
            redis_key=redis_key,
            current_depth=current_depth,
            max_depth=max_depth,
            retry_after_seconds=retry_after_seconds,
        )
        raise QueueCircuitBreakerOpenError(
            queue_name=queue_label,
            current_depth=current_depth,
            max_depth=max_depth,
            retry_after_seconds=retry_after_seconds,
        )

    return current_depth
