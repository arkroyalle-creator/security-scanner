"""Bounded-cardinality Prometheus exposition registry and worker Redis telemetry bridge."""

import inspect
import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request
from redis.exceptions import RedisError

from app.core.logging import get_logger

logger = get_logger(__name__)

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

HTTP_DURATION_BUCKETS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

KEY_SCAN_PHASE_SUM = "metrics:worker:scan_phase_duration_sum"
KEY_SCAN_PHASE_COUNT = "metrics:worker:scan_phase_duration_count"
KEY_PLUGIN_EXECUTIONS = "metrics:worker:plugin_executions_total"
KEY_AI_TRIAGE = "metrics:worker:ai_triage_total"
KEY_AI_HALLUCINATION_REJECTIONS = "metrics:worker:ai_hallucination_rejections_total"
KEY_PDF_FETCH_ATTEMPTS = "metrics:worker:pdf_render_fetch_attempts_total"
KEY_WORKER_HEARTBEATS = "metrics:worker:heartbeats"
KEY_SCHEDULED_SCANS_DISPATCHED = "secscan:metrics:scheduled_scans_dispatched_total"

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
_SAFE_PLUGIN_RE = re.compile(r"^[a-z0-9_-]{1,48}$")
_SAFE_METHOD_RE = re.compile(r"^[A-Z]{2,12}$")


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_escape_label(v)}"' for k, v in labels.items()]
    return "{" + ",".join(parts) + "}"


def _format_float(value: float) -> str:
    if value == int(value) and abs(value) < 1e15:
        return f"{value:.1f}"
    return f"{value:.6f}".rstrip("0").rstrip(".")


@dataclass
class _HistogramState:
    bucket_counts: list[int] = field(
        default_factory=lambda: [0] * len(HTTP_DURATION_BUCKETS),
    )
    total_count: int = 0
    total_sum: float = 0.0


async def _maybe_await(result: Any) -> Any:
    if inspect.isawaitable(result):
        return await result
    return result


async def _safe_hgetall(redis_client: Any, key: str) -> dict[str, str]:
    fn = getattr(redis_client, "hgetall", None)
    if not callable(fn):
        return {}
    try:
        raw = await _maybe_await(fn(key))
    except (RedisError, OSError, TimeoutError) as exc:
        logger.debug("metrics_redis_hgetall_failed", key=key, error_type=type(exc).__name__)
        return {}
    if not isinstance(raw, dict):
        return {}
    parsed: dict[str, str] = {}
    for k, v in raw.items():
        k_str = k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)
        v_str = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
        parsed[k_str] = v_str
    return parsed


async def _safe_get_int(redis_client: Any, key: str) -> int:
    fn = getattr(redis_client, "get", None)
    if not callable(fn):
        return 0
    try:
        raw = await _maybe_await(fn(key))
    except (RedisError, OSError, TimeoutError) as exc:
        logger.debug("metrics_redis_get_failed", key=key, error_type=type(exc).__name__)
        return 0
    if raw is None:
        return 0
    try:
        text = raw.decode("utf-8", errors="ignore") if isinstance(raw, bytes) else str(raw)
        return max(0, int(text))
    except (ValueError, TypeError):
        return 0


async def _safe_queue_depth(redis_client: Any, redis_key: str) -> int:
    """Read live queue depth supporting both ARQ sorted sets (ZCARD) and lists (LLEN)."""
    type_fn = getattr(redis_client, "type", None)
    zcard_fn = getattr(redis_client, "zcard", None)
    llen_fn = getattr(redis_client, "llen", None)
    try:
        if callable(type_fn):
            raw_type = await _maybe_await(type_fn(redis_key))
            key_type = (
                raw_type.decode("utf-8", errors="ignore")
                if isinstance(raw_type, bytes)
                else str(raw_type)
            )
            if key_type == "zset" and callable(zcard_fn):
                return max(0, int(await _maybe_await(zcard_fn(redis_key))))
            if key_type == "list" and callable(llen_fn):
                return max(0, int(await _maybe_await(llen_fn(redis_key))))
            return 0
        if callable(zcard_fn):
            return max(0, int(await _maybe_await(zcard_fn(redis_key))))
        if callable(llen_fn):
            return max(0, int(await _maybe_await(llen_fn(redis_key))))
    except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
        logger.debug(
            "metrics_redis_queue_depth_failed",
            key=redis_key,
            error_type=type(exc).__name__,
        )
    return 0


async def _safe_active_heartbeats(redis_client: Any, *, window_seconds: int = 300) -> int:
    zcount_fn = getattr(redis_client, "zcount", None)
    if not callable(zcount_fn):
        return 0
    cutoff = time.time() - float(window_seconds)
    try:
        count = await _maybe_await(zcount_fn(KEY_WORKER_HEARTBEATS, cutoff, "+inf"))
        return max(0, int(count))
    except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
        logger.debug("metrics_redis_heartbeat_read_failed", error_type=type(exc).__name__)
        return 0


async def read_queue_depth(redis_client: Any, redis_key: str) -> int:
    """Read live queue depth supporting both ARQ sorted sets (ZCARD) and lists (LLEN)."""
    return await _safe_queue_depth(redis_client, redis_key)


class PrometheusMetricsRegistry:
    """In-process HTTP metrics collector + live Redis bridge to worker SLO counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._http_durations: dict[tuple[str, str], _HistogramState] = defaultdict(_HistogramState)
        self._circuit_breaker_trips: dict[str, int] = {"fast": 0, "deep": 0}

    def record_circuit_breaker_trip(self, queue_name: str) -> None:
        """Increment bounded-cardinality circuit breaker trip counter for fast or deep queue."""
        clean_label = queue_name.removeprefix("queue:").strip().lower()
        queue_label = "deep" if clean_label == "deep" else "fast"
        with self._lock:
            self._circuit_breaker_trips[queue_label] = (
                self._circuit_breaker_trips.get(queue_label, 0) + 1
            )

    def observe_http_request(
        self,
        *,
        method: str,
        path_template: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        """Record an HTTP request with bounded-cardinality route templates (never raw UUIDs)."""
        clean_method = method.upper()
        if not _SAFE_METHOD_RE.fullmatch(clean_method):
            clean_method = "OTHER"
        safe_path = path_template if path_template.startswith("/") else "/unmatched"
        status_class = f"{max(1, min(5, status_code // 100))}xx"
        safe_duration = max(0.0, float(duration_seconds))

        with self._lock:
            self._http_requests[(clean_method, safe_path, status_class)] += 1
            hist = self._http_durations[(clean_method, safe_path)]
            hist.total_count += 1
            hist.total_sum += safe_duration
            for idx, bound in enumerate(HTTP_DURATION_BUCKETS):
                if safe_duration <= bound:
                    hist.bucket_counts[idx] += 1

    async def render_prometheus_text(self, redis_client: Any = None) -> str:
        """Serialize API + bridged worker SLO metrics in Prometheus 0.0.4 text format."""
        with self._lock:
            req_snapshot = sorted(self._http_requests.items())
            hist_snapshot = sorted(
                (
                    k,
                    (list(v.bucket_counts), v.total_count, v.total_sum),
                )
                for k, v in self._http_durations.items()
            )
            cb_snapshot = dict(self._circuit_breaker_trips)

        lines: list[str] = []

        # 1. API HTTP request counter
        lines.append(
            "# HELP secscan_http_requests_total Total HTTP requests by method, route, status class."
        )
        lines.append("# TYPE secscan_http_requests_total counter")
        for (method, path_template, status_class), count in req_snapshot:
            labels = _format_labels({
                "method": method,
                "path_template": path_template,
                "status_class": status_class,
            })
            lines.append(f"secscan_http_requests_total{labels} {count}")

        # 2. API HTTP request duration histogram
        lines.append(
            "# HELP secscan_http_request_duration_seconds HTTP request latency histogram."
        )
        lines.append("# TYPE secscan_http_request_duration_seconds histogram")
        for (method, path_template), (bucket_counts, total_count, total_sum) in hist_snapshot:
            for idx, bound in enumerate(HTTP_DURATION_BUCKETS):
                labels = _format_labels({
                    "method": method,
                    "path_template": path_template,
                    "le": str(bound),
                })
                lines.append(
                    f"secscan_http_request_duration_seconds_bucket{labels} {bucket_counts[idx]}"
                )
            inf_labels = _format_labels({
                "method": method,
                "path_template": path_template,
                "le": "+Inf",
            })
            base_labels = _format_labels({
                "method": method,
                "path_template": path_template,
            })
            lines.append(f"secscan_http_request_duration_seconds_bucket{inf_labels} {total_count}")
            lines.append(
                f"secscan_http_request_duration_seconds_sum{base_labels} "
                f"{_format_float(total_sum)}"
            )
            lines.append(f"secscan_http_request_duration_seconds_count{base_labels} {total_count}")

        # 3. Worker SLO metrics bridged from Redis
        phase_sums = await _safe_hgetall(redis_client, KEY_SCAN_PHASE_SUM)
        phase_counts = await _safe_hgetall(redis_client, KEY_SCAN_PHASE_COUNT)
        plugin_counts = await _safe_hgetall(redis_client, KEY_PLUGIN_EXECUTIONS)
        ai_triage_counts = await _safe_hgetall(redis_client, KEY_AI_TRIAGE)
        hallucination_counts = await _safe_hgetall(redis_client, KEY_AI_HALLUCINATION_REJECTIONS)
        pdf_fetch_attempts = await _safe_get_int(redis_client, KEY_PDF_FETCH_ATTEMPTS)
        scheduled_dispatched = await _safe_get_int(redis_client, KEY_SCHEDULED_SCANS_DISPATCHED)
        fast_depth = await _safe_queue_depth(redis_client, "queue:fast")
        deep_depth = await _safe_queue_depth(redis_client, "queue:deep")
        active_heartbeats = await _safe_active_heartbeats(redis_client)

        lines.append(
            "# HELP secscan_scan_phase_duration_seconds Cumulative scan phase duration and count."
        )
        lines.append("# TYPE secscan_scan_phase_duration_seconds summary")
        seen_phases = sorted(
            (set(phase_sums.keys()) | set(phase_counts.keys())) & _ALLOWED_PHASES
        )
        for phase in seen_phases:
            try:
                p_sum = max(0.0, float(phase_sums.get(phase, "0")))
                p_cnt = max(0, int(phase_counts.get(phase, "0")))
            except ValueError:
                continue
            p_labels = _format_labels({"phase": phase})
            lines.append(
                f"secscan_scan_phase_duration_seconds_sum{p_labels} {_format_float(p_sum)}"
            )
            lines.append(f"secscan_scan_phase_duration_seconds_count{p_labels} {p_cnt}")

        lines.append(
            "# HELP secscan_plugin_executions_total Total scanner plugin executions by outcome."
        )
        lines.append("# TYPE secscan_plugin_executions_total counter")
        for field_key, raw_val in sorted(plugin_counts.items()):
            if "|" not in field_key:
                continue
            plugin, outcome = field_key.split("|", 1)
            if not _SAFE_PLUGIN_RE.fullmatch(plugin) or outcome not in _ALLOWED_OUTCOMES:
                continue
            try:
                cnt = max(0, int(raw_val))
            except ValueError:
                continue
            labels = _format_labels({"plugin": plugin, "outcome": outcome})
            lines.append(f"secscan_plugin_executions_total{labels} {cnt}")

        lines.append(
            "# HELP secscan_ai_triage_total Total AI triage resolutions by source and language."
        )
        lines.append("# TYPE secscan_ai_triage_total counter")
        for field_key, raw_val in sorted(ai_triage_counts.items()):
            if "|" not in field_key:
                continue
            source, language = field_key.split("|", 1)
            if source not in _ALLOWED_TRIAGE_SOURCES or language not in _ALLOWED_LANGUAGES:
                continue
            try:
                cnt = max(0, int(raw_val))
            except ValueError:
                continue
            labels = _format_labels({"source": source, "language": language})
            lines.append(f"secscan_ai_triage_total{labels} {cnt}")

        lines.append(
            "# HELP secscan_ai_hallucination_rejections_total Rejected AI outputs (CVE/schema)."
        )
        lines.append("# TYPE secscan_ai_hallucination_rejections_total counter")
        for provider, raw_val in sorted(hallucination_counts.items()):
            if provider not in _ALLOWED_PROVIDERS:
                continue
            try:
                cnt = max(0, int(raw_val))
            except ValueError:
                continue
            labels = _format_labels({"provider": provider})
            lines.append(f"secscan_ai_hallucination_rejections_total{labels} {cnt}")

        lines.append(
            "# HELP secscan_pdf_render_fetch_attempts_total Blocked PDF renderer URL fetches "
            "(INV-09 SLO target: 0)."
        )
        lines.append("# TYPE secscan_pdf_render_fetch_attempts_total counter")
        lines.append(f"secscan_pdf_render_fetch_attempts_total {pdf_fetch_attempts}")

        lines.append("# HELP secscan_queue_depth Current pending scan jobs in Redis ARQ queues.")
        lines.append("# TYPE secscan_queue_depth gauge")
        lines.append(f'secscan_queue_depth{{queue="fast"}} {fast_depth}')
        lines.append(f'secscan_queue_depth{{queue="deep"}} {deep_depth}')

        lines.append(
            "# HELP secscan_circuit_breaker_trips_total Queue-flood circuit breaker trips (§7.3)."
        )
        lines.append("# TYPE secscan_circuit_breaker_trips_total counter")
        lines.append(
            f'secscan_circuit_breaker_trips_total{{queue="fast"}} {cb_snapshot.get("fast", 0)}'
        )
        lines.append(
            f'secscan_circuit_breaker_trips_total{{queue="deep"}} {cb_snapshot.get("deep", 0)}'
        )

        lines.append(
            "# HELP secscan_worker_active_heartbeats Count of fresh scanner worker job heartbeats."
        )
        lines.append("# TYPE secscan_worker_active_heartbeats gauge")
        lines.append(f"secscan_worker_active_heartbeats {active_heartbeats}")

        lines.append(
            "# HELP secscan_scheduled_scans_dispatched_total Total scheduled scans dispatched "
            "by the continuous scheduler loop."
        )
        lines.append("# TYPE secscan_scheduled_scans_dispatched_total counter")
        lines.append(f"secscan_scheduled_scans_dispatched_total {scheduled_dispatched}")

        return "\n".join(lines) + "\n"


def get_metrics_registry(request: Request) -> PrometheusMetricsRegistry:
    """FastAPI dependency returning the app-scoped PrometheusMetricsRegistry."""
    registry = getattr(request.app.state, "metrics", None)
    if not isinstance(registry, PrometheusMetricsRegistry):
        registry = PrometheusMetricsRegistry()
        request.app.state.metrics = registry
    return registry
