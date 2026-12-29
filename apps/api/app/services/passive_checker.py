"""Strictly passive, read-only HTTP security headers & TLS hygiene checker."""

import asyncio
import ipaddress
import re
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.guardrails.domain_validator import (
    InvalidHostnameError,
    normalize_and_validate_hostname,
)
from app.core.guardrails.redactor import redact_text
from app.core.guardrails.ssrf import (
    HostAddressResolverProtocol,
    SSRFBlockedError,
    resolve_and_validate_host,
    validate_ip,
)
from app.schemas.public_scan import (
    PassiveCheckItem,
    SecurityGrade,
    TLSInspectionResult,
)
from app.services.exceptions import PassiveCheckTimeoutError

PASSIVE_USER_AGENT = "SecScan-PassiveChecker/1.0 (+https://secscan.io/bot)"
_MAX_REDIRECTS = 3
_REDIRECT_STATUS_CODES = frozenset({301, 302, 307, 308})
_HSTS_MAX_AGE_RE = re.compile(r"(?i)max-age\s*=\s*(\d+)")
_SERVER_VERSION_RE = re.compile(r"/\d")
_MIN_STRONG_HSTS_SECONDS = 15_552_000  # 180 days
_TLS_WARN_DAYS = 14
_WAF_SERVER_INDICATORS = ("cloudflare", "akamai", "imperva", "incapsula", "ddos-guard")
_SENSITIVE_COOKIE_KEYWORDS = (
    "session",
    "sess",
    "sid",
    "token",
    "jwt",
    "auth",
    "csrf",
    "xsrf",
    "phpsessid",
    "jsessionid",
    "aspsessionid",
    "connect.sid",
)


@dataclass(frozen=True)
class HTTPProbeResponse:
    """Header-only response captured by a passive HTTP probe."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    final_scheme: Literal["https", "http"]
    url: str


@dataclass(frozen=True)
class PassiveCheckOutput:
    """Internal result of a complete passive security hygiene evaluation."""

    hostname: str
    score: int
    grade: SecurityGrade
    checked_at: datetime
    duration_ms: int
    tls: TLSInspectionResult
    checks: list[PassiveCheckItem]
    cta_message: str


@runtime_checkable
class TLSInspectorProtocol(Protocol):
    """Injectable passive TLS certificate inspector protocol."""

    async def inspect_tls(
        self,
        *,
        hostname: str,
        ip_address: str,
        port: int = 443,
        timeout_seconds: float = 2.5,
    ) -> TLSInspectionResult:
        """Inspect TLS protocol version and leaf certificate for hostname at validated ip."""


@runtime_checkable
class HTTPProbeProtocol(Protocol):
    """Injectable header-only single-hop HTTP probe protocol."""

    async def probe(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> HTTPProbeResponse:
        """Issue a single GET request (no automatic redirects) against validated ip_address."""


def _hostname_matches_pattern(hostname: str, pattern: str) -> bool:
    host = hostname.lower().rstrip(".")
    pat = pattern.lower().rstrip(".")
    if host == pat:
        return True
    if pat.startswith("*.") and len(pat) > 2:
        suffix = pat[1:]  # ".example.com"
        if host.endswith(suffix):
            prefix = host[: -len(suffix)]
            return bool(prefix) and "." not in prefix
    return False


def _parse_der_certificate(
    der_bytes: bytes,
    *,
    hostname: str,
    protocol_version: str | None,
) -> TLSInspectionResult:
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(UTC)
    not_after = cert.not_valid_after_utc
    delta_days = int((not_after - now).total_seconds() // 86400)
    is_expired = now >= not_after

    issuer_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_cn = str(issuer_attrs[0].value) if issuer_attrs else None

    dns_names: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_value = san_ext.value
        if isinstance(san_value, x509.SubjectAlternativeName):
            dns_names = list(san_value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        dns_names = [str(attr.value) for attr in cn_attrs]

    san_matches = any(_hostname_matches_pattern(hostname, pattern) for pattern in dns_names)

    return TLSInspectionResult(
        tls_supported=True,
        protocol_version=protocol_version,
        days_until_expiry=delta_days,
        is_expired=is_expired,
        issuer_cn=redact_text(issuer_cn, max_length=200) if issuer_cn else None,
        san_matches=san_matches,
        error=None,
    )


class StdlibTLSInspector:
    """Passive TLS inspector connecting directly to an SSRF-validated IP with SNI."""

    async def _handshake_and_extract(
        self,
        *,
        hostname: str,
        ip_address: str,
        port: int,
        verify: bool,
        timeout_seconds: float,
    ) -> TLSInspectionResult:
        ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        writer: asyncio.StreamWriter | None = None
        try:
            _, stream_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    ip_address,
                    port,
                    ssl=ctx,
                    server_hostname=hostname,
                ),
                timeout=timeout_seconds,
            )
            writer = stream_writer
            ssl_obj = stream_writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                return TLSInspectionResult(tls_supported=False, error="TLS handshake failed.")
            protocol_version: str | None = ssl_obj.version()
            der_bytes: bytes | None = ssl_obj.getpeercert(binary_form=True)
            if not der_bytes:
                return TLSInspectionResult(
                    tls_supported=True,
                    protocol_version=protocol_version,
                    error="Peer certificate unavailable.",
                )
            return _parse_der_certificate(
                der_bytes,
                hostname=hostname,
                protocol_version=protocol_version,
            )
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
                except (OSError, TimeoutError):
                    pass

    async def inspect_tls(
        self,
        *,
        hostname: str,
        ip_address: str,
        port: int = 443,
        timeout_seconds: float = 2.5,
    ) -> TLSInspectionResult:
        budget = min(timeout_seconds, 2.5)
        try:
            return await self._handshake_and_extract(
                hostname=hostname,
                ip_address=ip_address,
                port=port,
                verify=True,
                timeout_seconds=budget,
            )
        except ssl.SSLCertVerificationError as verify_exc:
            # Retry read-only cert metadata extraction without verification to report exact reason.
            try:
                parsed = await self._handshake_and_extract(
                    hostname=hostname,
                    ip_address=ip_address,
                    port=port,
                    verify=False,
                    timeout_seconds=min(budget, 1.5),
                )
                return parsed.model_copy(
                    update={"error": redact_text(str(verify_exc), max_length=250)},
                )
            except (ssl.SSLError, OSError, TimeoutError):
                return TLSInspectionResult(
                    tls_supported=True,
                    error=redact_text(str(verify_exc), max_length=250),
                )
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            return TLSInspectionResult(
                tls_supported=False,
                error=redact_text(f"{type(exc).__name__}: {exc}", max_length=250),
            )


class HttpxHTTPProbe:
    """Single-hop passive HTTPX probe pinned to an SSRF-validated IP (headers only)."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def probe(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> HTTPProbeResponse:
        parsed = urlsplit(url)
        scheme: Literal["https", "http"] = "https" if parsed.scheme == "https" else "http"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        query_suffix = f"?{parsed.query}" if parsed.query else ""
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}{query_suffix}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap expects sni_hostname as an ASCII str (never bytes).
        sni_host = hostname.encode("idna").decode("ascii")
        extensions: dict[str, object] = {"sni_hostname": sni_host} if scheme == "https" else {}
        timeout = httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 2.5))

        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            transport=self._transport,
        ) as client:
            async with client.stream(
                "GET",
                pinned_url,
                headers={
                    "Host": host_header,
                    "User-Agent": PASSIVE_USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,*/*;q=0.1",
                },
                extensions=extensions,
            ) as response:
                # Headers are already received; close immediately without downloading body (>0 KB).
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return HTTPProbeResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    final_scheme=scheme,
                    url=url,
                )


def _compute_grade(score: int) -> SecurityGrade:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _build_cta_message(grade: SecurityGrade, fail_count: int) -> str:
    if grade in {"A+", "A"} and fail_count == 0:
        return (
            "Strong HTTP/TLS baseline detected. Connect continuous subdomain, API, and "
            "weekly drift monitoring with SecScan."
        )
    return (
        f"Detected {fail_count} high-impact header/TLS gap(s). Create a free SecScan "
        "workspace for full external attack-surface discovery and AI-guided remediation."
    )


def _get_header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    lower_name = name.lower()
    return [value for key, value in headers if key.lower() == lower_name]


def _is_waf_bot_challenge(http_response: HTTPProbeResponse | None) -> bool:
    """Detect common Cloudflare/Akamai/Imperva HTTP 403/503 bot-challenge pages."""
    if http_response is None or http_response.status_code not in {403, 503}:
        return False
    headers = http_response.headers
    if _get_header_values(headers, "cf-mitigated"):
        return True
    server_vals = " ".join(_get_header_values(headers, "server")).lower()
    return any(indicator in server_vals for indicator in _WAF_SERVER_INDICATORS)


def _is_sensitive_cookie_name(cookie_name: str) -> bool:
    """Identify auth/session/token cookies requiring HttpOnly (avoids UI preference FPs)."""
    lower = cookie_name.lower()
    return any(keyword in lower for keyword in _SENSITIVE_COOKIE_KEYWORDS)


def _has_unsafe_csp_directives(csp_value: str) -> bool:
    directives: dict[str, str] = {}
    for raw_part in csp_value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split(None, 1)
        directive_name = tokens[0].lower()
        directive_val = tokens[1].lower() if len(tokens) > 1 else ""
        directives[directive_name] = directive_val

    for key in ("script-src", "default-src"):
        if key in directives and (
            "'unsafe-inline'" in directives[key] or "'unsafe-eval'" in directives[key]
        ):
            return True
    return False


def _evaluate_checks(
    *,
    http_response: HTTPProbeResponse | None,
    tls_result: TLSInspectionResult,
) -> list[PassiveCheckItem]:
    headers = http_response.headers if http_response is not None else ()
    waf_challenge = _is_waf_bot_challenge(http_response)
    waf_warning_note = (
        f"Target returned HTTP {http_response.status_code} WAF bot-challenge; "
        "header checks may be incomplete."
        if waf_challenge and http_response is not None
        else ""
    )
    checks: list[PassiveCheckItem] = []

    # 1. https_enforced (weight 20)
    if http_response is not None and http_response.final_scheme == "https":
        if waf_challenge:
            checks.append(
                PassiveCheckItem(
                    check_id="https_enforced",
                    title="HTTPS Enforced",
                    status="warn",
                    weight=20,
                    earned=15,
                    detail=redact_text(
                        f"Target served over HTTPS (HTTP {http_response.status_code}). "
                        f"{waf_warning_note}",
                    ),
                    recommendation=(
                        "HTTPS is active, but an edge WAF challenge intercepted the passive "
                        "probe; run an authorized scan or allowlist SecScan for full coverage."
                    ),
                )
            )
        else:
            checks.append(
                PassiveCheckItem(
                    check_id="https_enforced",
                    title="HTTPS Enforced",
                    status="pass",
                    weight=20,
                    earned=20,
                    detail=redact_text(
                        f"Target served over HTTPS (HTTP {http_response.status_code}).",
                    ),
                    recommendation="Keep HTTPS enforced across all apex and subdomain endpoints.",
                )
            )
    else:
        detail_msg = (
            "Target responded only over unencrypted HTTP."
            if http_response is not None
            else "Target did not return an HTTPS response."
        )
        checks.append(
            PassiveCheckItem(
                check_id="https_enforced",
                title="HTTPS Enforced",
                status="fail",
                weight=20,
                earned=0,
                detail=redact_text(detail_msg),
                recommendation="Enable HTTPS and issue permanent 301 redirects from HTTP to HTTPS.",
            )
        )

    # 2. tls_health (weight 15)
    modern_tls = tls_result.protocol_version in {"TLSv1.2", "TLSv1.3"}
    if (
        tls_result.tls_supported
        and not tls_result.is_expired
        and tls_result.san_matches
        and modern_tls
    ):
        if (
            tls_result.days_until_expiry is not None
            and tls_result.days_until_expiry < _TLS_WARN_DAYS
        ):
            checks.append(
                PassiveCheckItem(
                    check_id="tls_health",
                    title="TLS Certificate & Protocol Health",
                    status="warn",
                    weight=15,
                    earned=8,
                    detail=redact_text(
                        f"{tls_result.protocol_version} active, but certificate expires in "
                        f"{tls_result.days_until_expiry} day(s).",
                    ),
                    recommendation="Renew the TLS certificate immediately and automate renewal.",
                )
            )
        else:
            checks.append(
                PassiveCheckItem(
                    check_id="tls_health",
                    title="TLS Certificate & Protocol Health",
                    status="pass",
                    weight=15,
                    earned=15,
                    detail=redact_text(
                        f"Valid certificate on {tls_result.protocol_version} "
                        f"(expires in {tls_result.days_until_expiry} days).",
                    ),
                    recommendation="Continue supporting TLS 1.2/1.3 with automated renewal.",
                )
            )
    else:
        reasons: list[str] = []
        if not tls_result.tls_supported:
            reasons.append("TLS handshake unavailable")
        if tls_result.is_expired:
            reasons.append("certificate expired")
        if tls_result.tls_supported and not tls_result.san_matches:
            reasons.append("certificate SAN does not match hostname")
        if tls_result.tls_supported and not modern_tls:
            reasons.append(f"weak or unknown TLS protocol ({tls_result.protocol_version})")
        if tls_result.error and not reasons:
            reasons.append(tls_result.error)
        checks.append(
            PassiveCheckItem(
                check_id="tls_health",
                title="TLS Certificate & Protocol Health",
                status="fail",
                weight=15,
                earned=0,
                detail=redact_text(f"TLS health issue: {', '.join(reasons)}."),
                recommendation=(
                    "Install a valid trusted TLS certificate matching this hostname and "
                    "enforce TLS 1.2 or TLS 1.3."
                ),
            )
        )

    # 3. hsts (weight 15)
    hsts_values = _get_header_values(headers, "Strict-Transport-Security")
    if hsts_values:
        hsts_match = _HSTS_MAX_AGE_RE.search(hsts_values[0])
        max_age = int(hsts_match.group(1)) if hsts_match else 0
        if max_age >= _MIN_STRONG_HSTS_SECONDS:
            checks.append(
                PassiveCheckItem(
                    check_id="hsts",
                    title="HTTP Strict Transport Security (HSTS)",
                    status="pass",
                    weight=15,
                    earned=15,
                    detail=redact_text(f"HSTS enabled with max-age={max_age} seconds."),
                    recommendation="Consider includeSubDomains and HSTS preload once validated.",
                )
            )
        elif max_age > 0:
            checks.append(
                PassiveCheckItem(
                    check_id="hsts",
                    title="HTTP Strict Transport Security (HSTS)",
                    status="warn",
                    weight=15,
                    earned=8,
                    detail=redact_text(
                        f"HSTS max-age={max_age}s is below the recommended 15552000s (180 days).",
                    ),
                    recommendation=(
                        "Increase Strict-Transport-Security max-age to at least 15552000 "
                        "(ideally 31536000)."
                    ),
                )
            )
        else:
            checks.append(
                PassiveCheckItem(
                    check_id="hsts",
                    title="HTTP Strict Transport Security (HSTS)",
                    status="fail",
                    weight=15,
                    earned=0,
                    detail=redact_text("HSTS header present with zero or invalid max-age."),
                    recommendation=(
                        "Set Strict-Transport-Security: max-age=31536000; includeSubDomains."
                    ),
                )
            )
    else:
        checks.append(
            PassiveCheckItem(
                check_id="hsts",
                title="HTTP Strict Transport Security (HSTS)",
                status="warn" if waf_challenge else "fail",
                weight=15,
                earned=8 if waf_challenge else 0,
                detail=redact_text(
                    f"Strict-Transport-Security header not observed. {waf_warning_note}"
                    if waf_challenge
                    else "Strict-Transport-Security header is missing.",
                ),
                recommendation=(
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."
                ),
            )
        )

    # 4. csp (weight 15)
    csp_values = _get_header_values(headers, "Content-Security-Policy")
    if csp_values:
        combined_csp = "; ".join(csp_values)
        if _has_unsafe_csp_directives(combined_csp):
            checks.append(
                PassiveCheckItem(
                    check_id="csp",
                    title="Content Security Policy (CSP)",
                    status="warn",
                    weight=15,
                    earned=8,
                    detail=redact_text(
                        "Content-Security-Policy present but allows 'unsafe-inline' or "
                        "'unsafe-eval' in script-src/default-src.",
                    ),
                    recommendation=(
                        "Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or hashes."
                    ),
                )
            )
        else:
            checks.append(
                PassiveCheckItem(
                    check_id="csp",
                    title="Content Security Policy (CSP)",
                    status="pass",
                    weight=15,
                    earned=15,
                    detail="Strict Content-Security-Policy header is present.",
                    recommendation="Maintain strict CSP directives and monitor violation reports.",
                )
            )
    else:
        checks.append(
            PassiveCheckItem(
                check_id="csp",
                title="Content Security Policy (CSP)",
                status="warn" if waf_challenge else "fail",
                weight=15,
                earned=8 if waf_challenge else 0,
                detail=redact_text(
                    f"Content-Security-Policy header not observed. {waf_warning_note}"
                    if waf_challenge
                    else "Content-Security-Policy header is missing.",
                ),
                recommendation=(
                    "Deploy a Content-Security-Policy restricting script, object, "
                    "and frame sources."
                ),
            )
        )

    # 5. x_content_type_options (weight 10)
    xcto_values = _get_header_values(headers, "X-Content-Type-Options")
    if any(val.strip().lower() == "nosniff" for val in xcto_values):
        checks.append(
            PassiveCheckItem(
                check_id="x_content_type_options",
                title="MIME Sniffing Protection",
                status="pass",
                weight=10,
                earned=10,
                detail="X-Content-Type-Options: nosniff is set.",
                recommendation="Keep X-Content-Type-Options: nosniff on all HTTP responses.",
            )
        )
    else:
        checks.append(
            PassiveCheckItem(
                check_id="x_content_type_options",
                title="MIME Sniffing Protection",
                status="warn" if waf_challenge else "fail",
                weight=10,
                earned=5 if waf_challenge else 0,
                detail=redact_text(
                    f"X-Content-Type-Options: nosniff not observed. {waf_warning_note}"
                    if waf_challenge
                    else "X-Content-Type-Options: nosniff header is missing.",
                ),
                recommendation="Add X-Content-Type-Options: nosniff to prevent MIME confusion.",
            )
        )

    # 6. clickjacking_protection (weight 10)
    xfo_values = _get_header_values(headers, "X-Frame-Options")
    has_valid_xfo = any(val.strip().upper() in {"DENY", "SAMEORIGIN"} for val in xfo_values)
    has_frame_ancestors = any("frame-ancestors" in val.lower() for val in csp_values)
    if has_valid_xfo or has_frame_ancestors:
        mechanism = (
            "CSP frame-ancestors"
            if has_frame_ancestors
            else f"X-Frame-Options ({xfo_values[0].strip().upper()})"
        )
        checks.append(
            PassiveCheckItem(
                check_id="clickjacking_protection",
                title="Clickjacking Protection",
                status="pass",
                weight=10,
                earned=10,
                detail=redact_text(f"Clickjacking protection active via {mechanism}."),
                recommendation="Prefer CSP frame-ancestors alongside X-Frame-Options.",
            )
        )
    else:
        checks.append(
            PassiveCheckItem(
                check_id="clickjacking_protection",
                title="Clickjacking Protection",
                status="warn" if waf_challenge else "fail",
                weight=10,
                earned=5 if waf_challenge else 0,
                detail=redact_text(
                    f"Clickjacking protection headers not observed. {waf_warning_note}"
                    if waf_challenge
                    else "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
                ),
                recommendation="Add X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
            )
        )

    # 7. referrer_and_permissions_policy (weight 5)
    referrer_values = _get_header_values(headers, "Referrer-Policy")
    permissions_values = _get_header_values(headers, "Permissions-Policy")
    if referrer_values or permissions_values:
        present = [
            name
            for name, vals in (
                ("Referrer-Policy", referrer_values),
                ("Permissions-Policy", permissions_values),
            )
            if vals
        ]
        checks.append(
            PassiveCheckItem(
                check_id="referrer_and_permissions_policy",
                title="Referrer & Permissions Policy",
                status="pass",
                weight=5,
                earned=5,
                detail=redact_text(f"Configured browser privacy headers: {', '.join(present)}."),
                recommendation="Keep Referrer-Policy and Permissions-Policy restrictive.",
            )
        )
    else:
        checks.append(
            PassiveCheckItem(
                check_id="referrer_and_permissions_policy",
                title="Referrer & Permissions Policy",
                status="warn" if waf_challenge else "fail",
                weight=5,
                earned=3 if waf_challenge else 0,
                detail=redact_text(
                    f"Privacy policy headers not observed. {waf_warning_note}"
                    if waf_challenge
                    else "Both Referrer-Policy and Permissions-Policy headers are missing.",
                ),
                recommendation=(
                    "Set Referrer-Policy: strict-origin-when-cross-origin and a "
                    "least-privilege Permissions-Policy."
                ),
            )
        )

    # 8. info_leakage_and_cookies (weight 10)
    leakage_issues: list[str] = []
    server_values = _get_header_values(headers, "Server")
    powered_by_values = _get_header_values(headers, "X-Powered-By")

    for server_val in server_values:
        if _SERVER_VERSION_RE.search(server_val):
            leakage_issues.append(f"Verbose Server banner ({redact_text(server_val, 80)})")
    for powered_val in powered_by_values:
        if powered_val.strip():
            leakage_issues.append(f"X-Powered-By exposed ({redact_text(powered_val, 80)})")

    cookie_issues: list[str] = []
    set_cookie_values = _get_header_values(headers, "Set-Cookie")
    for raw_cookie in set_cookie_values:
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts:
            continue
        # Extract cookie name ONLY; never expose cookie value, and still redact name.
        cookie_name = redact_text(parts[0].split("=", 1)[0].strip() or "unnamed", max_length=64)
        lower_attrs = {attr.split("=", 1)[0].strip().lower() for attr in parts[1:]}
        missing_flags: list[str] = []
        if (
            http_response is None or http_response.final_scheme == "https"
        ) and "secure" not in lower_attrs:
            missing_flags.append("Secure")
        if _is_sensitive_cookie_name(cookie_name) and "httponly" not in lower_attrs:
            missing_flags.append("HttpOnly")
        if missing_flags:
            cookie_issues.append(f"cookie '{cookie_name}' missing {'/'.join(missing_flags)}")

    if not leakage_issues and not cookie_issues:
        checks.append(
            PassiveCheckItem(
                check_id="info_leakage_and_cookies",
                title="Header Fingerprinting & Cookie Hygiene",
                status="pass",
                weight=10,
                earned=10,
                detail="No verbose server version banners or insecure cookies detected.",
                recommendation="Keep server version tokens hidden and enforce Secure/HttpOnly.",
            )
        )
    elif leakage_issues and cookie_issues:
        all_issues = [*leakage_issues, *cookie_issues]
        checks.append(
            PassiveCheckItem(
                check_id="info_leakage_and_cookies",
                title="Header Fingerprinting & Cookie Hygiene",
                status="fail",
                weight=10,
                earned=0,
                detail=redact_text(f"Issues detected: {'; '.join(all_issues)}."),
                recommendation=(
                    "Strip Server/X-Powered-By version headers and mark all session cookies "
                    "with Secure, HttpOnly, and SameSite attributes."
                ),
            )
        )
    else:
        only_issues = leakage_issues or cookie_issues
        checks.append(
            PassiveCheckItem(
                check_id="info_leakage_and_cookies",
                title="Header Fingerprinting & Cookie Hygiene",
                status="warn",
                weight=10,
                earned=5,
                detail=redact_text(f"Hygiene warning: {'; '.join(only_issues)}."),
                recommendation=(
                    "Remove version numbers from Server/X-Powered-By headers and enforce "
                    "Secure and HttpOnly flags on cookies."
                ),
            )
        )

    return checks


class PassiveChecker:
    """Strictly passive, SSRF-hardened HTTP header & TLS checker."""

    def __init__(
        self,
        *,
        host_resolver: HostAddressResolverProtocol,
        tls_inspector: TLSInspectorProtocol,
        http_probe: HTTPProbeProtocol,
    ) -> None:
        self._host_resolver = host_resolver
        self._tls_inspector = tls_inspector
        self._http_probe = http_probe

    async def _validate_redirect_target(
        self,
        *,
        location: str,
        current_url: str,
    ) -> tuple[str, str, str]:
        next_url = urljoin(current_url, location.strip())
        parsed = urlsplit(next_url)
        if parsed.scheme not in {"http", "https"}:
            raise SSRFBlockedError(f"Blocked redirect to unsupported scheme: {parsed.scheme!r}")

        raw_host = parsed.hostname
        if not raw_host:
            raise SSRFBlockedError("Blocked redirect with missing hostname.")

        # If redirect targets a raw IP literal, run validate_ip first so private/IMDS IPs fail 403.
        try:
            ipaddress.ip_address(raw_host)
        except ValueError:
            pass
        else:
            validate_ip(raw_host)
            raise SSRFBlockedError("Blocked redirect to raw IP address.")

        try:
            next_hostname = normalize_and_validate_hostname(raw_host)
        except InvalidHostnameError as exc:
            raise SSRFBlockedError(f"Blocked redirect to restricted host: {exc}") from exc

        resolved_ips = await resolve_and_validate_host(
            next_hostname,
            resolver=self._host_resolver,
        )
        return (next_url, next_hostname, resolved_ips[0])

    async def _probe_with_safe_redirects(
        self,
        *,
        initial_url: str,
        initial_hostname: str,
        initial_ip: str,
        timeout_seconds: float,
    ) -> HTTPProbeResponse:
        current_url = initial_url
        current_host = initial_hostname
        current_ip = initial_ip

        for _hop in range(_MAX_REDIRECTS + 1):
            response = await self._http_probe.probe(
                url=current_url,
                hostname=current_host,
                ip_address=current_ip,
                timeout_seconds=timeout_seconds,
            )
            if response.status_code not in _REDIRECT_STATUS_CODES:
                return response

            locations = _get_header_values(response.headers, "Location")
            if not locations:
                return response

            if _hop == _MAX_REDIRECTS:
                return response

            current_url, current_host, current_ip = await self._validate_redirect_target(
                location=locations[0],
                current_url=current_url,
            )

        return response

    async def _run_probes(
        self,
        *,
        normalized_host: str,
        validated_ip: str,
        timeout_seconds: float,
    ) -> tuple[HTTPProbeResponse | None, TLSInspectionResult]:
        async def _probe_http_entry() -> HTTPProbeResponse | None:
            try:
                return await self._probe_with_safe_redirects(
                    initial_url=f"https://{normalized_host}/",
                    initial_hostname=normalized_host,
                    initial_ip=validated_ip,
                    timeout_seconds=timeout_seconds,
                )
            except SSRFBlockedError:
                raise
            except (httpx.HTTPError, OSError, ssl.SSLError):
                # Fall back to plaintext HTTP to detect HTTP->HTTPS redirect or HTTP-only service.
                try:
                    return await self._probe_with_safe_redirects(
                        initial_url=f"http://{normalized_host}/",
                        initial_hostname=normalized_host,
                        initial_ip=validated_ip,
                        timeout_seconds=timeout_seconds,
                    )
                except SSRFBlockedError:
                    raise
                except (httpx.HTTPError, OSError, ssl.SSLError):
                    return None

        http_response, tls_result = await asyncio.gather(
            _probe_http_entry(),
            self._tls_inspector.inspect_tls(
                hostname=normalized_host,
                ip_address=validated_ip,
                port=443,
                timeout_seconds=min(timeout_seconds, 2.5),
            ),
        )
        return (http_response, tls_result)

    async def run(self, raw_hostname: str, *, timeout_seconds: float = 5.0) -> PassiveCheckOutput:
        """Validate hostname/SSRF, run passive probes within budget, and score 0..100."""
        started = time.perf_counter()
        normalized_host = normalize_and_validate_hostname(raw_hostname)

        try:
            validated_ips = await asyncio.wait_for(
                resolve_and_validate_host(normalized_host, resolver=self._host_resolver),
                timeout=timeout_seconds,
            )
            elapsed = time.perf_counter() - started
            remaining_budget = max(0.1, timeout_seconds - elapsed)

            http_response, tls_result = await asyncio.wait_for(
                self._run_probes(
                    normalized_host=normalized_host,
                    validated_ip=validated_ips[0],
                    timeout_seconds=remaining_budget,
                ),
                timeout=remaining_budget,
            )
        except TimeoutError as exc:
            raise PassiveCheckTimeoutError(
                f"Passive security check for '{normalized_host}' exceeded the "
                f"{timeout_seconds:.1f}s timeout budget.",
            ) from exc

        checks = _evaluate_checks(http_response=http_response, tls_result=tls_result)
        score = max(0, min(100, sum(item.earned for item in checks)))
        grade = _compute_grade(score)
        fail_count = sum(1 for item in checks if item.status == "fail")
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))

        return PassiveCheckOutput(
            hostname=normalized_host,
            score=score,
            grade=grade,
            checked_at=datetime.now(UTC),
            duration_ms=duration_ms,
            tls=tls_result,
            checks=checks,
            cta_message=_build_cta_message(grade, fail_count),
        )
