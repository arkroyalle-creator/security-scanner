"""Typed domain-layer exceptions mapped to RFC 7807 HTTP responses in main.py."""


class QuotaExceededError(Exception):
    """Raised when an organization exceeds its plan tier resource quota."""


class DomainAlreadyExistsError(Exception):
    """Raised when registering a hostname already present in the organization."""


class DomainNotFoundError(Exception):
    """Raised when a requested domain does not exist within the organization."""


class DomainNotVerifiedError(Exception):
    """Raised when triggering a scan on an unverified or expired domain (INV-01)."""


class DomainVerificationFailedError(Exception):
    """Raised when live cryptographic ownership verification does not succeed."""

    def __init__(self, *, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.detail = detail


class ScanNotFoundError(Exception):
    """Raised when a requested scan job does not exist within the organization."""


class ScanStateConflictError(Exception):
    """Raised when an invalid scan state transition is requested (e.g. cancelling terminal scan)."""


class FindingNotFoundError(Exception):
    """Raised when a requested finding does not exist within the organization."""


class PassiveCheckTimeoutError(Exception):
    """Raised when the passive public security check exceeds its wall-clock budget (504)."""

    def __init__(self, detail: str = "Passive security check timed out.") -> None:
        super().__init__(detail)
        self.detail = detail
