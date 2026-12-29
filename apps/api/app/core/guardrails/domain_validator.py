"""Strict RFC 1035/1123 hostname normalization and command-injection defense."""

import ipaddress
import re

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


class InvalidHostnameError(ValueError):
    """Raised when an input hostname fails RFC syntax, safety, or policy checks."""


def _is_raw_ip(candidate: str) -> bool:
    if candidate.startswith("[") and candidate.endswith("]"):
        unwrapped = candidate[1:-1]
    else:
        unwrapped = candidate
    try:
        ipaddress.ip_address(unwrapped)
    except ValueError:
        return False
    return True


def normalize_and_validate_hostname(raw: str) -> str:
    """Normalize and strictly validate a public external domain hostname.

    Defends against command injection, URL/path smuggling, raw IP targets,
    and internal/reserved DNS namespaces.
    """
    if not isinstance(raw, str):
        raise InvalidHostnameError("Hostname must be a string.")

    stripped = raw.strip()
    if not stripped:
        raise InvalidHostnameError("Hostname must not be empty.")

    if "://" in stripped:
        raise InvalidHostnameError("Hostname must not include a URL scheme.")

    if _is_raw_ip(stripped):
        raise InvalidHostnameError("Raw IP addresses are not permitted; provide a domain name.")

    if any(ch.isspace() or ch in _FORBIDDEN_CHARS or ord(ch) < 32 for ch in stripped):
        raise InvalidHostnameError("Hostname contains forbidden characters.")

    # Strip at most one trailing DNS root dot (double dots remain invalid).
    candidate = stripped[:-1] if stripped.endswith(".") else stripped
    candidate = candidate.lower()

    if not candidate or len(candidate) > _MAX_HOSTNAME_LENGTH:
        raise InvalidHostnameError("Hostname length must be between 1 and 253 characters.")

    if _is_raw_ip(candidate):
        raise InvalidHostnameError("Raw IP addresses are not permitted; provide a domain name.")

    if candidate in _RESERVED_HOSTNAMES:
        raise InvalidHostnameError("Reserved or internal hostnames are not permitted.")

    if not _HOSTNAME_REGEX.fullmatch(candidate):
        raise InvalidHostnameError("Hostname is not a valid RFC 1035/1123 domain name.")

    tld = candidate.rsplit(".", 1)[-1]
    if tld.isdigit():
        raise InvalidHostnameError("Hostname TLD must not be all-numeric.")

    if tld in _RESERVED_TLDS:
        raise InvalidHostnameError("Reserved or internal TLDs are not permitted.")

    return candidate
