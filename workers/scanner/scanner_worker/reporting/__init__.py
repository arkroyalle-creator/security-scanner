"""Reporting package: envelope crypto, PDF containment sanitizer, WeasyPrint builder, notifier."""

from scanner_worker.reporting.crypto import (
    EnvelopeCryptoError,
    decode_aes256_key,
    decrypt_config,
    encrypt_config,
)
from scanner_worker.reporting.notifier import (
    NotificationDispatcher,
    compute_hmac_signature,
    validate_webhook_destination_url,
)
from scanner_worker.reporting.pdf_builder import (
    BuiltReportResult,
    ExecutiveReportData,
    LocalFileReportStorage,
    ReportFindingEntry,
    ReportStorageProtocol,
    build_executive_pdf,
    compile_html_to_pdf,
    render_report_html,
)
from scanner_worker.reporting.sanitize import (
    DenyAllURLFetcher,
    RenderContainmentViolationError,
    strip_dangerous_text,
)

__all__ = [
    "BuiltReportResult",
    "DenyAllURLFetcher",
    "EnvelopeCryptoError",
    "ExecutiveReportData",
    "LocalFileReportStorage",
    "NotificationDispatcher",
    "RenderContainmentViolationError",
    "ReportFindingEntry",
    "ReportStorageProtocol",
    "build_executive_pdf",
    "compile_html_to_pdf",
    "compute_hmac_signature",
    "decode_aes256_key",
    "decrypt_config",
    "encrypt_config",
    "render_report_html",
    "strip_dangerous_text",
    "validate_webhook_destination_url",
]
