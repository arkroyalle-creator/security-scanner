"""Non-destructive scanner plugins implementing BaseScannerPlugin."""

from scanner_worker.contracts import BaseScannerPlugin
from scanner_worker.plugins.api_security_plugin import ApiSecurityPlugin
from scanner_worker.plugins.dns_hygiene_plugin import DnsHygienePlugin
from scanner_worker.plugins.email_security_plugin import EmailSecurityPlugin
from scanner_worker.plugins.js_analyzer_plugin import (
    JsAnalyzerPlugin,
    RedactedSecretMatch,
    extract_api_endpoints,
    extract_same_scope_script_urls,
    extract_sourcemap_url,
    is_valid_sourcemap_json,
    scan_js_for_secrets,
)
from scanner_worker.plugins.nuclei_plugin import (
    FORBIDDEN_NUCLEI_TAGS,
    NucleiPlugin,
    NucleiSafePlugin,
    parse_nuclei_jsonl,
    resolve_default_nuclei_config,
    validate_safe_nuclei_config,
)
from scanner_worker.plugins.passive_http_plugin import PassiveHttpHygienePlugin
from scanner_worker.plugins.sensitive_exposure_plugin import (
    ExposureFetcherProtocol,
    ExposureFetchResponse,
    HttpxExposureFetcher,
    SensitiveExposurePlugin,
    Soft404Baseline,
    build_soft404_baseline,
    extract_dotenv_key_names,
    is_html_response,
    is_soft_404_match,
)
from scanner_worker.plugins.subfinder_plugin import SubfinderPlugin, is_in_scope_subdomain
from scanner_worker.plugins.takeover_risk_plugin import (
    TAKEOVER_SIGNATURES,
    SubdomainTakeoverRiskPlugin,
    TakeoverSignature,
    match_takeover_provider,
)
from scanner_worker.plugins.tech_fingerprint_plugin import (
    TechFingerprintPlugin,
    TechFingerprintResult,
    fingerprint_http_response,
)
from scanner_worker.plugins.tls_deep_audit_plugin import (
    TlsDeepAuditPlugin,
    TlsHandshakeSnapshot,
    hostname_matches_san,
)
from scanner_worker.plugins.web_app_surface_plugin import (
    HttpxSurfaceFetcher,
    SurfaceFetcherProtocol,
    SurfaceFetchResponse,
    WebAppSurfacePlugin,
    parse_csp_weaknesses,
    parse_set_cookie_missing_flags,
)
from scanner_worker.plugins.wildcard_filter import WildcardFilter


def build_default_plugins() -> tuple[BaseScannerPlugin, ...]:
    """Return the default curated, non-overlapping 3-phase scanner plugin pipeline (10 plugins)."""
    return (
        SubfinderPlugin(),
        EmailSecurityPlugin(),
        TechFingerprintPlugin(emit_version_disclosure=False),
        TlsDeepAuditPlugin(),
        PassiveHttpHygienePlugin(),
        ApiSecurityPlugin(),
        JsAnalyzerPlugin(),
        SubdomainTakeoverRiskPlugin(),
        SensitiveExposurePlugin(),
        WebAppSurfacePlugin(),
    )


__all__ = [
    "FORBIDDEN_NUCLEI_TAGS",
    "TAKEOVER_SIGNATURES",
    "ApiSecurityPlugin",
    "DnsHygienePlugin",
    "EmailSecurityPlugin",
    "ExposureFetchResponse",
    "ExposureFetcherProtocol",
    "HttpxExposureFetcher",
    "HttpxSurfaceFetcher",
    "JsAnalyzerPlugin",
    "NucleiPlugin",
    "NucleiSafePlugin",
    "PassiveHttpHygienePlugin",
    "RedactedSecretMatch",
    "SensitiveExposurePlugin",
    "Soft404Baseline",
    "SubdomainTakeoverRiskPlugin",
    "SubfinderPlugin",
    "SurfaceFetchResponse",
    "SurfaceFetcherProtocol",
    "TakeoverSignature",
    "TechFingerprintPlugin",
    "TechFingerprintResult",
    "TlsDeepAuditPlugin",
    "TlsHandshakeSnapshot",
    "WebAppSurfacePlugin",
    "WildcardFilter",
    "build_default_plugins",
    "build_soft404_baseline",
    "extract_api_endpoints",
    "extract_dotenv_key_names",
    "extract_same_scope_script_urls",
    "extract_sourcemap_url",
    "fingerprint_http_response",
    "hostname_matches_san",
    "is_html_response",
    "is_in_scope_subdomain",
    "is_soft_404_match",
    "is_valid_sourcemap_json",
    "match_takeover_provider",
    "parse_csp_weaknesses",
    "parse_nuclei_jsonl",
    "parse_set_cookie_missing_flags",
    "resolve_default_nuclei_config",
    "scan_js_for_secrets",
    "validate_safe_nuclei_config",
]
