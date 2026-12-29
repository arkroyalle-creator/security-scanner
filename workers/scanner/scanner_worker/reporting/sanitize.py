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
        self.blocked_attempts: int = 0
        self.blocked_urls: list[str] = []

    def __call__(self, url: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        safe_url = redact_text(str(url), max_length=300)
        self.blocked_attempts += 1
        self.blocked_urls.append(safe_url)
        logger.error(
            "pdf_render_external_fetch_blocked",
            blocked_url=safe_url,
            blocked_attempts=self.blocked_attempts,
        )
        raise RenderContainmentViolationError(
            f"Blocked external resource fetch in PDF renderer: {safe_url}",
        )
