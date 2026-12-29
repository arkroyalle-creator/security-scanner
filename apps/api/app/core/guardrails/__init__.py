"""Tier-1 security guardrails: hostname validation, SSRF, DNS verification, redaction."""

from app.core.guardrails.dns_verify import (
    AsyncDNSResolver,
    DNSResolverProtocol,
    DNSVerificationResult,
    generate_verification_token,
    verify_dns_txt,
)
from app.core.guardrails.domain_validator import (
    InvalidHostnameError,
    normalize_and_validate_hostname,
)
from app.core.guardrails.redactor import redact_dict, redact_text, shannon_entropy
from app.core.guardrails.ssrf import (
    AsyncHostAddressResolver,
    HostAddressResolverProtocol,
    SSRFBlockedError,
    resolve_and_validate_host,
    validate_ip,
)

__all__ = [
    "AsyncDNSResolver",
    "AsyncHostAddressResolver",
    "DNSResolverProtocol",
    "DNSVerificationResult",
    "HostAddressResolverProtocol",
    "InvalidHostnameError",
    "SSRFBlockedError",
    "generate_verification_token",
    "normalize_and_validate_hostname",
    "redact_dict",
    "redact_text",
    "resolve_and_validate_host",
    "shannon_entropy",
    "validate_ip",
    "verify_dns_txt",
]
