"""Scanner guardrails package: hostname/SSRF/redaction, subprocess PGID caps, and body caps."""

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
from scanner_worker.guardrails.subprocess_runner import (
    InvalidSubprocessArgError,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    run_safe_subprocess,
)

__all__ = [
    "BLOCKED_EXTRA_NETS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "AsyncHostResolver",
    "HostResolverProtocol",
    "InvalidHostnameError",
    "InvalidSubprocessArgError",
    "SSRFBlockedError",
    "SubprocessOutputLimitError",
    "SubprocessResult",
    "SubprocessTimeoutError",
    "is_dev_mock_host",
    "normalize_and_validate_hostname",
    "read_capped_stream",
    "redact_dict",
    "redact_text",
    "resolve_and_validate_host",
    "run_safe_subprocess",
    "shannon_entropy",
    "validate_ip",
]
