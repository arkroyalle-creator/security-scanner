"""In-memory secret, PII, and control-character redaction guardrail (INV-06)."""

import math
import re
from collections import Counter
from typing import Any

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PLACEHOLDER_RE = re.compile(r"^\[REDACTED_[A-Z_]+\]$")
_WHITESPACE_TOKEN_RE = re.compile(r"\S+")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"(?:postgres|postgresql|mysql|mongodb|redis)(?:\+\w+)?://[^\s\"'<>]+"
        ),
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

_HIGH_ENTROPY_MIN_LENGTH = 20
_HIGH_ENTROPY_THRESHOLD = 4.5
_TRUNCATION_SUFFIX = "... [TRUNCATED]"


def shannon_entropy(token: str) -> float:
    """Calculate Shannon entropy in bits per character."""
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


def _redact_high_entropy_token(match: re.Match[str]) -> str:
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
    """Scrub control characters, known secret patterns, and high-entropy tokens."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)

    for pattern, placeholder in _SECRET_PATTERNS:
        cleaned = pattern.sub(placeholder, cleaned)

    cleaned = _WHITESPACE_TOKEN_RE.sub(_redact_high_entropy_token, cleaned)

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
