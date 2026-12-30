"""Bounded-cardinality worker SLO telemetry bridge writing to Redis metrics:worker:*."""

import hashlib
import time
from typing import Literal

from redis.asyncio import Redis
from redis.exceptions import RedisError

from scanner_worker.logging import get_logger

logger = get_logger(__name__)

ScanPhase = Literal[
    "verifying_dns",
    "recon",
    "probe",
    "scan",
    "diff",
    "ai_triage",
    "pdf_render",
]
PluginOutcome = Literal["ok", "error", "timeout", "throttled", "skipped"]
TriageMetricSource = Literal[
    "ollama",
    "gemini",
    "cache_l1",
    "cache_l2",
    "deterministic_fallback",
]
MetricLanguage = Literal["en", "ar", "ckb"]

KEY_SCAN_PHASE_SUM = "metrics:worker:scan_phase_duration_sum"
KEY_SCAN_PHASE_COUNT = "metrics:worker:scan_phase_duration_count"
KEY_PLUGIN_EXECUTIONS = "metrics:worker:plugin_executions_total"
KEY_AI_TRIAGE = "metrics:worker:ai_triage_total"
KEY_AI_HALLUCINATION_REJECTIONS = "metrics:worker:ai_hallucination_rejections_total"
KEY_PDF_FETCH_ATTEMPTS = "metrics:worker:pdf_render_fetch_attempts_total"
KEY_WORKER_HEARTBEATS = "metrics:worker:heartbeats"

_ALLOWED_PHASES = frozenset({
    "verifying_dns",
    "recon",
    "probe",
    "scan",
    "diff",
    "ai_triage",
    "pdf_render",
})
_ALLOWED_OUTCOMES = frozenset({"ok", "error", "timeout", "throttled", "skipped"})
_ALLOWED_TRIAGE_SOURCES = frozenset({
    "ollama",
    "gemini",
    "cache_l1",
    "cache_l2",
    "deterministic_fallback",
})
_ALLOWED_LANGUAGES = frozenset({"en", "ar", "ckb"})
_ALLOWED_PROVIDERS = frozenset({"ollama", "gemini"})


def _anonymize_heartbeat_member(raw_key: str) -> str:
    """Hash job identifiers so no raw UUIDs ever enter Redis metric keys."""
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
    return f"hb:{digest}"


class WorkerMetricsRecorder:
    """Non-fatal async Redis metrics recorder bridging worker SLOs to API /metrics."""

    def __init__(self, redis_client: Redis | None = None) -> None:
        self._redis = redis_client

    async def record_phase_duration(self, phase: ScanPhase, duration_seconds: float) -> None:
        """Record scan execution phase duration in seconds."""
        if self._redis is None or phase not in _ALLOWED_PHASES:
            return
        safe_duration = max(0.0, float(duration_seconds))
        try:
            await self._redis.hincrbyfloat(KEY_SCAN_PHASE_SUM, phase, safe_duration)  # type: ignore[misc]
            await self._redis.hincrby(KEY_SCAN_PHASE_COUNT, phase, 1)  # type: ignore[misc]
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_phase_write_failed", error_type=type(exc).__name__)

    async def record_plugin_execution(self, plugin: str, outcome: PluginOutcome) -> None:
        """Record a bounded plugin execution outcome."""
        if self._redis is None or outcome not in _ALLOWED_OUTCOMES:
            return
        clean_plugin = "".join(
            ch for ch in plugin.strip().lower() if ch.isalnum() or ch in {"_", "-"}
        )[:48]
        if not clean_plugin:
            return
        try:
            await self._redis.hincrby(  # type: ignore[misc]
                KEY_PLUGIN_EXECUTIONS,
                f"{clean_plugin}|{outcome}",
                1,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_plugin_write_failed", error_type=type(exc).__name__)

    async def record_ai_triage(
        self,
        *,
        source: TriageMetricSource,
        language: MetricLanguage,
    ) -> None:
        """Record AI triage resolution source and report language."""
        if (
            self._redis is None
            or source not in _ALLOWED_TRIAGE_SOURCES
            or language not in _ALLOWED_LANGUAGES
        ):
            return
        try:
            await self._redis.hincrby(KEY_AI_TRIAGE, f"{source}|{language}", 1)  # type: ignore[misc]
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_ai_write_failed", error_type=type(exc).__name__)

    async def record_ai_hallucination_rejection(self, provider: str) -> None:
        """Increment AI hallucination / schema validation rejection counter."""
        clean_provider = provider.strip().lower()
        if self._redis is None or clean_provider not in _ALLOWED_PROVIDERS:
            return
        try:
            await self._redis.hincrby(  # type: ignore[misc]
                KEY_AI_HALLUCINATION_REJECTIONS,
                clean_provider,
                1,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_hallucination_write_failed", error_type=type(exc).__name__)

    async def record_pdf_fetch_attempt(self, count: int = 1) -> None:
        """Increment INV-09 PDF renderer containment breach counter (SLO target: 0)."""
        if self._redis is None or count <= 0:
            return
        try:
            await self._redis.incrby(KEY_PDF_FETCH_ATTEMPTS, int(count))
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_pdf_write_failed", error_type=type(exc).__name__)

    async def record_heartbeat(
        self,
        job_key: str,
        *,
        stale_window_seconds: int = 300,
    ) -> None:
        """Register or refresh an active job heartbeat timestamp and prune stale entries."""
        if self._redis is None:
            return
        now_ts = time.time()
        member = _anonymize_heartbeat_member(job_key)
        try:
            await self._redis.zadd(KEY_WORKER_HEARTBEATS, {member: now_ts})
            await self._redis.zremrangebyscore(
                KEY_WORKER_HEARTBEATS,
                "-inf",
                now_ts - float(stale_window_seconds),
            )
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_heartbeat_write_failed", error_type=type(exc).__name__)

    async def clear_heartbeat(self, job_key: str) -> None:
        """Remove a completed or failed job from the active heartbeat gauge set."""
        if self._redis is None:
            return
        member = _anonymize_heartbeat_member(job_key)
        try:
            await self._redis.zrem(KEY_WORKER_HEARTBEATS, member)
        except (RedisError, OSError, TimeoutError) as exc:
            logger.debug("worker_metrics_heartbeat_clear_failed", error_type=type(exc).__name__)
