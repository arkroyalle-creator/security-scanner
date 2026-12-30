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


class FindingCommentNotFoundError(Exception):
    """Raised when a requested finding comment does not exist within the organization."""


class ReportNotFoundError(Exception):
    """Raised when a generated scan report does not exist or cannot be located."""


class ReportIntegrityError(Exception):
    """Raised when a stored PDF report fails SHA-256 or magic-header integrity checks."""


class NotificationChannelNotFoundError(Exception):
    """Raised when a notification channel does not exist within the organization."""


class InvalidNotificationConfigError(Exception):
    """Raised when a notification channel payload fails schema or format validation."""


class ApiKeyNotFoundError(Exception):
    """Raised when an API key does not exist within the organization."""


class OrganizationNotFoundError(Exception):
    """Raised when an organization record does not exist."""


class MemberNotFoundError(Exception):
    """Raised when an organization member record does not exist within the organization."""


class ForbiddenError(Exception):
    """Raised when an authenticated actor lacks permission for a privileged operation (403)."""


class ConflictError(Exception):
    """Raised when a state or uniqueness/capacity constraint prevents an operation (409)."""


class ValidationRuleError(Exception):
    """Raised when domain-level business validation rules fail (RFC 7807 422)."""


class PassiveCheckTimeoutError(Exception):
    """Raised when the passive public security check exceeds its wall-clock budget (504)."""

    def __init__(self, detail: str = "Passive security check timed out.") -> None:
        super().__init__(detail)
        self.detail = detail
