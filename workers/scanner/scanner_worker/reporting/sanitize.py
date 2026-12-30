"""PDF renderer containment guardrails and text sanitizer (INV-09 / ADR-012)."""

import base64
import binascii
import re
from typing import Any

from scanner_worker.guardrails import redact_text
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

MAX_INLINE_LOGO_BYTES = 131_072
_MAX_INLINE_LOGO_B64_CHARS = 180_000
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")

# Strip Unicode BiDi override/isolate controls (Trojan Source / CWE-1007).
_BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]")

_PNG_PREFIX = "data:image/png;base64,"
_JPEG_PREFIX = "data:image/jpeg;base64,"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"


class RenderContainmentViolationError(RuntimeError):
    """Raised whenever WeasyPrint attempts to fetch ANY external or disallowed URL resource."""


def strip_dangerous_text(value: str, max_len: int = 2000) -> str:
    """Scrub BiDi overrides, ASCII control chars, secrets, and high-entropy tokens pre-render."""
    bidi_clean = _BIDI_CONTROL_RE.sub("", value)
    return redact_text(bidi_clean, max_length=max_len)


def validate_brand_hex_color(raw: str | None, *, default: str = "#1d4ed8") -> str:
    """Return a validated lowercase #RRGGBB color or fall back cleanly to default."""
    if not raw:
        return default
    cleaned = raw.strip()
    if _HEX_COLOR_RE.fullmatch(cleaned):
        return cleaned.lower()
    return default


def validate_inline_image_data_uri(raw: str | None) -> tuple[bytes, str] | None:
    """Validate an in-memory PNG/JPEG base64 data URI (<= 128 KiB, magic-byte verified).

    Returns (decoded_bytes, mime_type) ONLY for strictly valid PNG or JPEG data URIs.
    Returns None for all http://, https://, file://, ftp://, data:image/svg+xml,
    data:text/html, oversized, malformed, or magic-byte-spoofed inputs.
    """
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned.startswith(_PNG_PREFIX):
        prefix = _PNG_PREFIX
        mime_type = "image/png"
        expected_magic = _PNG_MAGIC
    elif cleaned.startswith(_JPEG_PREFIX):
        prefix = _JPEG_PREFIX
        mime_type = "image/jpeg"
        expected_magic = _JPEG_MAGIC
    else:
        return None

    b64_part = cleaned[len(prefix) :]
    if not b64_part or len(b64_part) > _MAX_INLINE_LOGO_B64_CHARS:
        return None

    try:
        decoded = base64.b64decode(b64_part, validate=True)
    except (ValueError, binascii.Error):
        return None

    if len(decoded) == 0 or len(decoded) > MAX_INLINE_LOGO_BYTES:
        return None

    if not decoded.startswith(expected_magic):
        return None

    return (decoded, mime_type)


def canonicalize_inline_image_data_uri(raw: str | None) -> str | None:
    """Return a normalized PNG/JPEG data URI if valid, otherwise None."""
    parsed = validate_inline_image_data_uri(raw)
    if parsed is None:
        return None
    decoded, mime_type = parsed
    canonical_b64 = base64.b64encode(decoded).decode("ascii")
    return f"data:{mime_type};base64,{canonical_b64}"


class DenyAllURLFetcher:
    """Strict INV-09 WeasyPrint url_fetcher permitting ONLY validated in-memory PNG/JPEG logos.

    Blocks ALL http://, https://, file://, ftp://, data:image/svg+xml, data:text/html,
    data:text/css, and malformed/oversized URIs without touching network or filesystem.
    """

    def __init__(self) -> None:
        self.fetch_attempt_count: int = 0
        self.blocked_urls: list[str] = []

    @property
    def blocked_attempts(self) -> int:
        """Backward-compatible alias for fetch_attempt_count."""
        return self.fetch_attempt_count

    def reset(self) -> None:
        """Reset per-render fetch counters."""
        self.fetch_attempt_count = 0
        self.blocked_urls.clear()

    def __call__(self, url: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        raw_url = str(url)
        validated = validate_inline_image_data_uri(raw_url)
        if validated is not None:
            decoded_bytes, mime_type = validated
            return {"string": decoded_bytes, "mime_type": mime_type}

        safe_url = redact_text(raw_url, max_length=300)
        self.fetch_attempt_count += 1
        self.blocked_urls.append(safe_url)
        logger.error(
            "pdf_render_external_fetch_blocked",
            blocked_url=safe_url,
            fetch_attempt_count=self.fetch_attempt_count,
        )
        raise RenderContainmentViolationError(
            f"Blocked external resource fetch in PDF renderer: {safe_url}",
        )
