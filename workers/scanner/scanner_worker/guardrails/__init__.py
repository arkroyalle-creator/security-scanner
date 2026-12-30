"""Scanner guardrails: hostname/SSRF/redaction, subprocess PGID caps, body caps, WAF limiter."""

from scanner_worker.guardrails.body_cap import (
    DEFAULT_MAX_RESPONSE_BYTES,
    read_capped_stream,
)
from scanner_worker.guardrails.core import (
    BLOCKED_EXTRA_NETS,
    AsyncHostResolver,
    HostResolverProtocol,
    InvalidHostnameError,
    SSRFBlockedError,
    is_dev_mock_host,
    normalize_and_validate_hostname,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
    shannon_entropy,
    validate_ip,
)
from scanner_worker.guardrails.http_verify import (
    WELL_KNOWN_MAX_BYTES,
    WELL_KNOWN_PATH,
    AsyncWellKnownReverifier,
    HttpxWellKnownReverifier,
    WellKnownVerifyResult,
)
from scanner_worker.guardrails.rate_limiter import (
    DEFAULT_CONSECUTIVE_429_THRESHOLD,
    DEFAULT_MAX_RETRY_AFTER_SECONDS,
    DEFAULT_RPS_STEPS,
    AdaptiveWafRateLimiter,
    WafThrottlingAbortError,
)
from scanner_worker.guardrails.subprocess_runner import (
    InvalidSubprocessArgError,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    run_bounded_subprocess,
    run_safe_subprocess,
)

__all__ = [
    "BLOCKED_EXTRA_NETS",
    "DEFAULT_CONSECUTIVE_429_THRESHOLD",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_RETRY_AFTER_SECONDS",
    "DEFAULT_RPS_STEPS",
    "WELL_KNOWN_MAX_BYTES",
    "WELL_KNOWN_PATH",
    "AdaptiveWafRateLimiter",
    "AsyncHostResolver",
    "AsyncWellKnownReverifier",
    "HostResolverProtocol",
    "HttpxWellKnownReverifier",
    "InvalidHostnameError",
    "InvalidSubprocessArgError",
    "SSRFBlockedError",
    "SubprocessOutputLimitError",
    "SubprocessResult",
    "SubprocessTimeoutError",
    "WafThrottlingAbortError",
    "WellKnownVerifyResult",
    "is_dev_mock_host",
    "normalize_and_validate_hostname",
    "read_capped_stream",
    "redact_dict",
    "redact_text",
    "resolve_and_validate_host",
    "run_bounded_subprocess",
    "run_safe_subprocess",
    "shannon_entropy",
    "validate_ip",
]
