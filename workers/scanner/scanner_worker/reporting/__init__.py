"""Reporting package: envelope crypto, PDF containment sanitizer, WeasyPrint builder, notifier."""

from scanner_worker.reporting.channel_formatters import (
    AlertEvent,
    AlertFindingSummary,
    format_discord_payload,
    format_generic_webhook_payload,
    format_slack_payload,
    format_telegram_payload,
)
from scanner_worker.reporting.crypto import (
    EnvelopeCryptoError,
    decode_aes256_key,
    decrypt_config,
    encrypt_config,
)
from scanner_worker.reporting.email_templates import (
    EmailDigestFinding,
    EmailLanguage,
    RenderedEmailDigest,
    ScanEmailDigestInput,
    render_scan_digest_email,
)
from scanner_worker.reporting.notifier import (
    NotificationDispatcher,
    compute_hmac_signature,
    sanitize_delivery_error,
    validate_webhook_destination_url,
)
from scanner_worker.reporting.pdf_builder import (
    BuiltReportResult,
    ExecutiveReportData,
    LocalFileReportStorage,
    ReportFindingEntry,
    ReportStorageProtocol,
    bidi_isolate,
    build_executive_pdf,
    compile_html_to_pdf,
    render_report_html,
)
from scanner_worker.reporting.sanitize import (
    DenyAllURLFetcher,
    RenderContainmentViolationError,
    canonicalize_inline_image_data_uri,
    strip_dangerous_text,
    validate_brand_hex_color,
    validate_inline_image_data_uri,
)
from scanner_worker.reporting.storage import (
    LocalReportStorage,
    ReportStorageBackend,
    S3CompatibleReportStorage,
    build_worker_report_storage,
    validate_report_storage_key,
)

__all__ = [
    "AlertEvent",
    "AlertFindingSummary",
    "BuiltReportResult",
    "DenyAllURLFetcher",
    "EmailDigestFinding",
    "EmailLanguage",
    "EnvelopeCryptoError",
    "ExecutiveReportData",
    "LocalFileReportStorage",
    "LocalReportStorage",
    "NotificationDispatcher",
    "RenderContainmentViolationError",
    "RenderedEmailDigest",
    "ReportFindingEntry",
    "ReportStorageBackend",
    "ReportStorageProtocol",
    "S3CompatibleReportStorage",
    "ScanEmailDigestInput",
    "bidi_isolate",
    "build_executive_pdf",
    "build_worker_report_storage",
    "canonicalize_inline_image_data_uri",
    "compile_html_to_pdf",
    "compute_hmac_signature",
    "decode_aes256_key",
    "decrypt_config",
    "encrypt_config",
    "format_discord_payload",
    "format_generic_webhook_payload",
    "format_slack_payload",
    "format_telegram_payload",
    "render_report_html",
    "render_scan_digest_email",
    "sanitize_delivery_error",
    "strip_dangerous_text",
    "validate_brand_hex_color",
    "validate_inline_image_data_uri",
    "validate_report_storage_key",
    "validate_webhook_destination_url",
]
