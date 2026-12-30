"""PDF renderer containment guardrails and text sanitizer (INV-09 / ADR-012)."""

from typing import Any

from scanner_worker.guardrails import redact_text
from scanner_worker.logging import get_logger

logger = get_logger(__name__)


class RenderContainmentViolationError(RuntimeError):
    """Raised whenever WeasyPrint attempts to fetch ANY external or local URL resource."""


def strip_dangerous_text(value: str, max_len: int = 2000) -> str:
    """Scrub ASCII control characters, known secrets, and high-entropy tokens pre-render."""
    return redact_text(value, max_length=max_len)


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
