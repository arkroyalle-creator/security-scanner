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
    "NotificationDispatcher",
    "RenderContainmentViolationError",
    "RenderedEmailDigest",
    "ReportFindingEntry",
    "ReportStorageProtocol",
    "ScanEmailDigestInput",
    "bidi_isolate",
    "build_executive_pdf",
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
    "validate_webhook_destination_url",
]
