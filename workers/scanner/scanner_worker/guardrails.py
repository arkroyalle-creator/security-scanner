"""Self-contained hostname, SSRF, and secret-redaction guardrails for the scanner worker."""

import asyncio
import ipaddress
import math
import re
import socket
from collections import Counter
from typing import Any, Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver

_HOSTNAME_REGEX = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_MAX_HOSTNAME_LENGTH = 253
_FORBIDDEN_CHARS = frozenset({
    "/",
    "?",
    "#",
    ":",
    "@",
    ";",
    "|",
    "&",
    "$",
    "`",
    "\\",
    "'",
    '"',
    "(",
    ")",
    "<",
    ">",
    "\x00",
})
_RESERVED_HOSTNAMES = frozenset({"localhost"})
_RESERVED_TLDS = frozenset({
    "localhost",
    "local",
    "internal",
    "arpa",
    "lan",
    "home",
    "corp",
    "example",
    "invalid",
    "test",
})

BLOCKED_EXTRA_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.ip_network("169.254.169.254/32"), # Cloud IMDSv1/v2
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PLACEHOLDER_RE = re.compile(r"^\[REDACTED_[A-Z_]+\]$")
_WHITESPACE_TOKEN_RE = re.compile(r"\S+")
_TRUNCATION_SUFFIX = "... [TRUNCATED]"
_HIGH_ENTROPY_MIN_LENGTH = 20
_HIGH_ENTROPY_THRESHOLD = 4.5

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis)(?:\+\w+)?://[^\s\"'<>]+"),
        "[REDACTED_DB_URL]",
    ),
    (
        re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        "[REDACTED_AUTH_HEADER]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
        "[REDACTED_STRIPE_KEY]",
    ),
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
)


class InvalidHostnameError(ValueError):
    """Raised when a target hostname fails syntax, safety, or policy checks."""


class SSRFBlockedError(ValueError):
    """Raised when a target IP or hostname resolves to a restricted/non-public address."""


def _is_raw_ip(candidate: str) -> bool:
    unwrapped = (
        candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    )
    try:
        ipaddress.ip_address(unwrapped)
    except ValueError:
        return False
    return True


def is_dev_mock_host(
    hostname: str,
    *,
    allow_mock_hosts: frozenset[str],
    env: str,
) -> bool:
    """Return True ONLY when ENV=development and hostname is explicitly allowlisted."""
    return env == "development" and hostname.strip().lower() in allow_mock_hosts


def normalize_and_validate_hostname(
    raw: str,
    *,
    allow_mock_hosts: frozenset[str] = frozenset(),
    env: str = "production",
) -> str:
    """Validate and normalize a target hostname with optional dev-only mock target opt-in."""
    stripped = raw.strip()
    if not stripped:
        raise InvalidHostnameError("Hostname must not be empty.")
    if "://" in stripped:
        raise InvalidHostnameError("Hostname must not include a URL scheme.")
    if any(ch.isspace() or ch in _FORBIDDEN_CHARS or ord(ch) < 32 for ch in stripped):
        raise InvalidHostnameError("Hostname contains forbidden characters.")

    candidate = stripped[:-1] if stripped.endswith(".") else stripped
    candidate = candidate.lower()

    if is_dev_mock_host(candidate, allow_mock_hosts=allow_mock_hosts, env=env):
        if re.fullmatch(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", candidate):
            return candidate

    if not candidate or len(candidate) > _MAX_HOSTNAME_LENGTH:
        raise InvalidHostnameError("Hostname length must be between 1 and 253 characters.")
    if _is_raw_ip(candidate):
        raise InvalidHostnameError("Raw IP addresses are not permitted.")
    if candidate in _RESERVED_HOSTNAMES:
        raise InvalidHostnameError("Reserved hostnames are not permitted.")
    if not _HOSTNAME_REGEX.fullmatch(candidate):
        raise InvalidHostnameError("Hostname is not a valid RFC 1035/1123 domain name.")

    tld = candidate.rsplit(".", 1)[-1]
    if tld.isdigit() or tld in _RESERVED_TLDS:
        raise InvalidHostnameError("Reserved or numeric TLDs are not permitted.")
    return candidate


def _parse_and_unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        ip = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid IP address: {raw_ip!r}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def validate_ip(
    raw_ip: str,
    self_egress_ips: frozenset[str] = frozenset(),
) -> str:
    """Validate raw_ip is a globally routable public IP not on any restricted CIDR or blocklist."""
    ip = _parse_and_unwrap_ip(raw_ip)

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {ip}")

    for net in BLOCKED_EXTRA_NETS:
        if ip.version == net.version and ip in net:
            raise SSRFBlockedError(f"Blocked restricted CIDR IP address: {ip}")

    if self_egress_ips:
        normalized_egress: set[str] = set()
        for egress in self_egress_ips:
            try:
                normalized_egress.add(str(_parse_and_unwrap_ip(egress)))
            except SSRFBlockedError:
                continue
        if str(ip) in normalized_egress:
            raise SSRFBlockedError(f"Blocked self-egress IP address: {ip}")

    return str(ip)


@runtime_checkable
class HostResolverProtocol(Protocol):
    """Injectable async host IP resolver protocol."""

    async def resolve_ips(self, hostname: str) -> list[str]:
        """Resolve all IPv4/IPv6 addresses for hostname."""


class AsyncHostResolver:
    """Default non-blocking A/AAAA DNS resolver (with system fallback for dev mock hosts)."""

    def __init__(self, *, timeout: float = 3.0, lifetime: float = 5.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def _query(self, hostname: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        try:
            answer = await resolver.resolve(hostname, rdtype)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
            OSError,
        ):
            return []
        return [rdata.to_text() for rdata in answer]

    async def resolve_ips(self, hostname: str) -> list[str]:
        v4, v6 = await asyncio.gather(
            self._query(hostname, "A"),
            self._query(hostname, "AAAA"),
        )
        return [*v4, *v6]


async def _resolve_dev_mock_host(hostname: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"Failed to resolve dev mock target '{hostname}'") from exc
    ips = sorted({str(info[4][0]) for info in infos})
    if not ips:
        raise SSRFBlockedError(f"No IPs resolved for dev mock target '{hostname}'")
    return ips


async def resolve_and_validate_host(
    hostname: str,
    self_egress_ips: frozenset[str] = frozenset(),
    *,
    resolver: HostResolverProtocol | None = None,
    allow_mock_hosts: frozenset[str] = frozenset(),
    env: str = "production",
) -> list[str]:
    """Resolve and validate every IP for hostname (fail-closed if any single IP is non-public)."""
    if is_dev_mock_host(hostname, allow_mock_hosts=allow_mock_hosts, env=env):
        if resolver is not None:
            raw_mock_ips = await resolver.resolve_ips(hostname)
            if raw_mock_ips:
                return sorted({str(_parse_and_unwrap_ip(ip)) for ip in raw_mock_ips})
        return await _resolve_dev_mock_host(hostname)

    active_resolver = resolver if resolver is not None else AsyncHostResolver()
    try:
        raw_ips = await active_resolver.resolve_ips(hostname)
    except SSRFBlockedError:
        raise
    except (dns.exception.DNSException, OSError, TimeoutError) as exc:
        raise SSRFBlockedError(f"Failed to resolve public IPs for {hostname}") from exc

    if not raw_ips:
        raise SSRFBlockedError(f"No public routable IPs resolved for {hostname}")

    validated = sorted({validate_ip(raw_ip, self_egress_ips) for raw_ip in raw_ips})
    if not validated:
        raise SSRFBlockedError(f"No public routable IPs resolved for {hostname}")
    return validated


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _has_mixed_char_classes(token: str) -> bool:
    classes = (
        any(ch.islower() for ch in token),
        any(ch.isupper() for ch in token),
        any(ch.isdigit() for ch in token),
        any(not ch.isalnum() for ch in token),
    )
    return sum(classes) >= 2


def _redact_high_entropy(match: re.Match[str]) -> str:
    token = match.group(0)
    if _PLACEHOLDER_RE.fullmatch(token) or "[REDACTED_" in token:
        return token
    if (
        len(token) >= _HIGH_ENTROPY_MIN_LENGTH
        and _has_mixed_char_classes(token)
        and shannon_entropy(token) > _HIGH_ENTROPY_THRESHOLD
    ):
        return "[REDACTED_HIGH_ENTROPY]"
    return token


def redact_text(text: str, max_length: int = 1500) -> str:
    """Scrub control characters, known secrets, high-entropy tokens, and cap length."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    for pattern, placeholder in _SECRET_PATTERNS:
        cleaned = pattern.sub(placeholder, cleaned)
    cleaned = _WHITESPACE_TOKEN_RE.sub(_redact_high_entropy, cleaned)

    if len(cleaned) > max_length:
        if max_length <= len(_TRUNCATION_SUFFIX):
            return _TRUNCATION_SUFFIX[:max_length]
        return f"{cleaned[: max_length - len(_TRUNCATION_SUFFIX)]}{_TRUNCATION_SUFFIX}"
    return cleaned


def _redact_value(value: Any, *, max_length: int) -> Any:
    if isinstance(value, str):
        return redact_text(value, max_length=max_length)
    if isinstance(value, dict):
        return {str(k): _redact_value(v, max_length=max_length) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, max_length=max_length) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item, max_length=max_length) for item in value)
    return value


def redact_dict(payload: dict[str, Any], *, max_length: int = 1500) -> dict[str, Any]:
    """Recursively redact all string values in a dictionary without mutating input."""
    return {str(k): _redact_value(v, max_length=max_length) for k, v in payload.items()}
