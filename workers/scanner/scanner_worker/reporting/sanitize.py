"""PDF renderer containment guardrails and text sanitizer (INV-09 / ADR-012)."""

import re
from typing import Any

from scanner_worker.guardrails import redact_text
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

# Strip Unicode BiDi override/isolate controls (Trojan Source / CWE-1007).
_BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]")


class RenderContainmentViolationError(RuntimeError):
    """Raised whenever WeasyPrint attempts to fetch ANY external or local URL resource."""


def strip_dangerous_text(value: str, max_len: int = 2000) -> str:
    """Scrub BiDi overrides, ASCII control chars, secrets, and high-entropy tokens pre-render."""
    bidi_clean = _BIDI_CONTROL_RE.sub("", value)
    return redact_text(bidi_clean, max_length=max_len)


class DenyAllURLFetcher:
    """Strict deny-all WeasyPrint url_fetcher eliminating PDF renderer SSRF (INV-09)."""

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
        safe_url = redact_text(str(url), max_length=300)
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
