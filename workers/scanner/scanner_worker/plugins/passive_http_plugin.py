"""Passive HTTP header, CORS, cookie hygiene, and security.txt scanner plugin."""

import ipaddress
import re
import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    HostResolverProtocol,
    InvalidHostnameError,
    SSRFBlockedError,
    normalize_and_validate_hostname,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
    validate_ip,
)

USER_AGENT = "SecScan-ScannerWorker/1.0 (+https://secscan.io/responsible-scanning)"
_MAX_BODY_BYTES = 16_384
_MAX_REDIRECTS = 3
_REDIRECT_STATUSES = frozenset({301, 302, 307, 308})
_SERVER_VERSION_RE = re.compile(r"/\d")
_SECURITY_TXT_CONTACT_RE = re.compile(r"(?im)^\s*Contact\s*:\s*\S+")
_HTML_PREFIXES = ("<!doctype html", "<html", "<head", "<body")


def _is_valid_rfc9116_security_txt(resp: "FetchedHTTPResponse") -> bool:
    """Validate RFC 9116 security.txt (200 OK, non-HTML, contains Contact: line)."""
    if resp.status_code != 200:
        return False
    ct_vals = [
        v.split(";", 1)[0].strip().lower()
        for k, v in resp.headers
        if k.lower() == "content-type"
    ]
    if any(ct in {"text/html", "application/xhtml+xml"} for ct in ct_vals):
        return False
    preview = resp.body_preview.lstrip()
    lower_head = preview[:256].lower()
    if any(lower_head.startswith(prefix) for prefix in _HTML_PREFIXES):
        return False
    return _SECURITY_TXT_CONTACT_RE.search(preview) is not None


@dataclass(frozen=True)
class FetchedHTTPResponse:
    """Bounded read-only HTTP response captured by HTTPFetchProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body_preview: str
    final_scheme: Literal["https", "http"]
    url: str


@runtime_checkable
class HTTPFetchProtocol(Protocol):
    """Injectable single-hop bounded HTTP fetcher protocol."""

    async def fetch(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> FetchedHTTPResponse:
        """Issue a single read-only GET request (no automatic redirects, max 16 KB body)."""


class HttpxFetcher:
    """Default pinned-IP httpx fetcher with 16 KB body cap and follow_redirects=False."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def fetch(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> FetchedHTTPResponse:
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

        timeout = httpx.Timeout(min(timeout_seconds, 10.0), connect=min(timeout_seconds, 4.0))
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
                    "User-Agent": USER_AGENT,
                },
                extensions=extensions,
            ) as response:
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    remaining = _MAX_BODY_BYTES - total
                    if remaining <= 0:
                        break
                    piece = chunk[:remaining]
                    chunks.append(piece)
                    total += len(piece)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                body_text = b"".join(chunks).decode("utf-8", errors="replace")
                return FetchedHTTPResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body_preview=redact_text(body_text, max_length=2000),
                    final_scheme=scheme,
                    url=url,
                )


def _header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    lower = name.lower()
    return [val for key, val in headers if key.lower() == lower]


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


class PassiveHttpHygienePlugin(BaseScannerPlugin):
    """Non-destructive HTTP header, CORS, cookie, banner, and security.txt auditor."""

    plugin_id = "passive_http_hygiene"
    timeout_seconds = 20.0

    def __init__(
        self,
        *,
        fetcher: HTTPFetchProtocol | None = None,
        host_resolver: HostResolverProtocol | None = None,
    ) -> None:
        self._fetcher: HTTPFetchProtocol = fetcher if fetcher is not None else HttpxFetcher()
        self._host_resolver = host_resolver

    async def _validate_redirect(
        self,
        *,
        location: str,
        current_url: str,
        ctx: PluginContext,
    ) -> tuple[str, str, str]:
        next_url = urljoin(current_url, location.strip())
        parsed = urlsplit(next_url)
        if parsed.scheme not in {"http", "https"}:
            raise SSRFBlockedError(f"Blocked redirect to unsupported scheme: {parsed.scheme!r}")
        raw_host = parsed.hostname
        if not raw_host:
            raise SSRFBlockedError("Blocked redirect with missing hostname.")

        try:
            ipaddress.ip_address(raw_host)
        except ValueError:
            pass
        else:
            validate_ip(raw_host)
            raise SSRFBlockedError("Blocked redirect to raw IP address.")

        try:
            next_host = normalize_and_validate_hostname(
                raw_host,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
        except InvalidHostnameError as exc:
            raise SSRFBlockedError(f"Blocked redirect to restricted host: {exc}") from exc

        resolved = await resolve_and_validate_host(
            next_host,
            resolver=self._host_resolver,
            allow_mock_hosts=ctx.allow_mock_hosts,
            env=ctx.env,
        )
        return (next_url, next_host, resolved[0])

    async def _fetch_safe(
        self,
        *,
        url: str,
        ctx: PluginContext,
    ) -> FetchedHTTPResponse:
        current_url = url
        current_host = ctx.hostname
        current_ip = ctx.resolved_ips[0]

        for hop in range(_MAX_REDIRECTS + 1):
            if ctx.rate_limiter is not None:
                await ctx.rate_limiter.acquire()
            resp = await self._fetcher.fetch(
                url=current_url,
                hostname=current_host,
                ip_address=current_ip,
                timeout_seconds=min(ctx.timeout_seconds, 10.0),
            )
            if ctx.rate_limiter is not None:
                retry_vals = _header_values(resp.headers, "Retry-After")
                ctx.rate_limiter.record_response(
                    resp.status_code,
                    retry_vals[0] if retry_vals else None,
                )
            if resp.status_code not in _REDIRECT_STATUSES or hop == _MAX_REDIRECTS:
                return resp
            locations = _header_values(resp.headers, "Location")
            if not locations:
                return resp
            current_url, current_host, current_ip = await self._validate_redirect(
                location=locations[0],
                current_url=current_url,
                ctx=ctx,
            )
        return resp

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        base_url = _format_base_url(ctx.scheme, ctx.hostname, ctx.port)
        root_url = f"{base_url}/"
        security_txt_url = f"{base_url}/.well-known/security.txt"

        try:
            root_resp = await self._fetch_safe(url=root_url, ctx=ctx)
        except SSRFBlockedError as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(str(exc), max_length=300),
            )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"HTTP fetch error: {type(exc).__name__}", max_length=300),
            )

        security_txt_status: int | None = None
        security_txt_valid = False
        try:
            sec_resp = await self._fetch_safe(url=security_txt_url, ctx=ctx)
            security_txt_status = sec_resp.status_code
            security_txt_valid = _is_valid_rfc9116_security_txt(sec_resp)
        except (SSRFBlockedError, httpx.HTTPError, OSError, TimeoutError):
            security_txt_status = None

        if not security_txt_valid:
            fallback_sec_url = f"{base_url}/security.txt"
            try:
                fb_resp = await self._fetch_safe(url=fallback_sec_url, ctx=ctx)
                if _is_valid_rfc9116_security_txt(fb_resp):
                    security_txt_valid = True
                    security_txt_status = fb_resp.status_code
            except (SSRFBlockedError, httpx.HTTPError, OSError, TimeoutError):
                pass

        headers = root_resp.headers
        tech_stack: list[str] = []
        server_vals = _header_values(headers, "Server")
        powered_vals = _header_values(headers, "X-Powered-By")
        for val in (*server_vals, *powered_vals):
            cleaned = redact_text(val.strip(), max_length=80)
            if cleaned and cleaned not in tech_stack:
                tech_stack.append(cleaned)

        asset = DiscoveredAsset(
            asset_type="http_service",
            value=base_url,
            ip_addresses=ctx.resolved_ips,
            ports=(ctx.port,),
            tech_stack=tuple(tech_stack),
        )

        findings: list[UnifiedFinding] = []

        # 1. Missing Strict-Transport-Security (when HTTPS)
        hsts_vals = _header_values(headers, "Strict-Transport-Security")
        if root_resp.final_scheme == "https" and not hsts_vals:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_hsts",
                    asset_value=base_url,
                    location=root_url,
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-319",
                    owasp_category="A02:2021",
                    evidence=redact_dict({"url": root_url, "status_code": root_resp.status_code}),
                    remediation_summary=(
                        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                        "to all HTTPS responses."
                    ),
                )
            )

        # 2. Missing Content-Security-Policy
        csp_vals = _header_values(headers, "Content-Security-Policy")
        if not csp_vals:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_csp",
                    asset_value=base_url,
                    location=root_url,
                    title="Missing Content-Security-Policy (CSP) Header",
                    severity="medium",
                    cvss_score=Decimal("5.4"),
                    cwe_id="CWE-693",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url, "header": "Content-Security-Policy"}),
                    remediation_summary=(
                        "Configure a strict Content-Security-Policy header restricting script "
                        "and frame origins."
                    ),
                )
            )

        # 3. Missing X-Content-Type-Options: nosniff
        xcto_vals = _header_values(headers, "X-Content-Type-Options")
        if not any(v.strip().lower() == "nosniff" for v in xcto_vals):
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_x_content_type_options",
                    asset_value=base_url,
                    location=root_url,
                    title="Missing X-Content-Type-Options: nosniff Header",
                    severity="low",
                    cvss_score=Decimal("3.7"),
                    cwe_id="CWE-693",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url, "observed": xcto_vals}),
                    remediation_summary="Add 'X-Content-Type-Options: nosniff' to HTTP responses.",
                )
            )

        # 4. Missing Clickjacking Protection
        xfo_vals = _header_values(headers, "X-Frame-Options")
        has_xfo = any(v.strip().upper() in {"DENY", "SAMEORIGIN"} for v in xfo_vals)
        has_frame_ancestors = any("frame-ancestors" in v.lower() for v in csp_vals)
        if not (has_xfo or has_frame_ancestors):
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_clickjacking_protection",
                    asset_value=base_url,
                    location=root_url,
                    title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                    severity="low",
                    cvss_score=Decimal("3.8"),
                    cwe_id="CWE-1021",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url}),
                    remediation_summary=(
                        "Add 'X-Frame-Options: DENY' and CSP 'frame-ancestors none' directives."
                    ),
                )
            )

        # 5. Permissive CORS
        acao_vals = _header_values(headers, "Access-Control-Allow-Origin")
        acac_vals = _header_values(headers, "Access-Control-Allow-Credentials")
        has_wildcard_acao = any(v.strip() == "*" for v in acao_vals)
        has_creds_true = any(v.strip().lower() == "true" for v in acac_vals)
        if has_wildcard_acao and has_creds_true:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="permissive_cors_credentials",
                    asset_value=base_url,
                    location=root_url,
                    title="Wildcard CORS Combined With Access-Control-Allow-Credentials: true",
                    severity="high",
                    cvss_score=Decimal("7.5"),
                    cwe_id="CWE-942",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "url": root_url,
                        "access_control_allow_origin": "*",
                        "access_control_allow_credentials": "true",
                    }),
                    remediation_summary=(
                        "Restrict Access-Control-Allow-Origin to an explicit allowlist of "
                        "trusted origins when credentials are enabled."
                    ),
                )
            )
        elif has_wildcard_acao:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="wildcard_cors_root",
                    asset_value=base_url,
                    location=root_url,
                    title="Wildcard Access-Control-Allow-Origin (*) Configured on Root",
                    severity="info",
                    cvss_score=Decimal("0.0"),
                    cwe_id="CWE-942",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url, "access_control_allow_origin": "*"}),
                    remediation_summary=(
                        "Review whether public cross-origin reads are intended; otherwise "
                        "restrict Access-Control-Allow-Origin."
                    ),
                )
            )

        # 6. Insecure Set-Cookie flags (NEVER include cookie values in evidence!)
        insecure_cookies: list[dict[str, Any]] = []
        for raw_cookie in _header_values(headers, "Set-Cookie"):
            parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
            if not parts:
                continue
            cookie_name = redact_text(parts[0].split("=", 1)[0].strip() or "unnamed", 64)
            attrs = {attr.split("=", 1)[0].strip().lower() for attr in parts[1:]}
            missing: list[str] = []
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if "secure" not in attrs:
                missing.append("Secure")
            if missing:
                insecure_cookies.append({
                    "cookie_name": cookie_name,
                    "missing_flags": missing,
                    "redacted_preview": f"{cookie_name}=[REDACTED_COOKIE_VALUE]",
                })
        if insecure_cookies:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="insecure_cookie_flags",
                    asset_value=base_url,
                    location=root_url,
                    title="Session or Application Cookie Missing Secure/HttpOnly Flags",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-614",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url, "cookies": insecure_cookies}),
                    remediation_summary=(
                        "Mark all sensitive cookies with Secure, HttpOnly, and SameSite=Lax/Strict."
                    ),
                )
            )

        # 7. Server / Technology version banner leakage
        leaked_banners: dict[str, str] = {}
        for sv in server_vals:
            if _SERVER_VERSION_RE.search(sv):
                leaked_banners["Server"] = redact_text(sv.strip(), 100)
        for pv in powered_vals:
            if pv.strip():
                leaked_banners["X-Powered-By"] = redact_text(pv.strip(), 100)
        if leaked_banners:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="server_version_disclosure",
                    asset_value=base_url,
                    location=root_url,
                    title="Server or Technology Version Banner Disclosed in HTTP Headers",
                    severity="low",
                    cvss_score=Decimal("3.1"),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"url": root_url, "headers": leaked_banners}),
                    remediation_summary=(
                        "Disable Server version tokens and remove X-Powered-By headers."
                    ),
                )
            )

        # 8. Missing or unsafe Referrer-Policy header (CWE-200)
        referrer_vals = [v.strip() for v in _header_values(headers, "Referrer-Policy") if v.strip()]
        referrer_tokens = [
            tok.strip().lower()
            for raw in referrer_vals
            for tok in raw.split(",")
            if tok.strip()
        ]
        if not referrer_tokens or "unsafe-url" in referrer_tokens:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="MISSING_REFERRER_POLICY",
                    asset_value=base_url,
                    location=root_url,
                    title=(
                        "Unsafe Referrer-Policy ('unsafe-url') Configured"
                        if "unsafe-url" in referrer_tokens
                        else "Missing Referrer-Policy HTTP Security Header"
                    ),
                    severity="low",
                    cvss_score=Decimal("3.1"),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "url": root_url,
                        "header": "Referrer-Policy",
                        "observed": referrer_vals,
                    }),
                    remediation_summary=(
                        "Set 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer') "
                        "to prevent sensitive URL paths and query parameters from leaking to "
                        "third-party origins."
                    ),
                )
            )

        # 9. Missing Permissions-Policy / Feature-Policy header (CWE-693)
        perm_vals = [v.strip() for v in _header_values(headers, "Permissions-Policy") if v.strip()]
        feat_vals = [v.strip() for v in _header_values(headers, "Feature-Policy") if v.strip()]
        if not perm_vals and not feat_vals:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="MISSING_PERMISSIONS_POLICY",
                    asset_value=base_url,
                    location=root_url,
                    title="Missing Permissions-Policy HTTP Security Header",
                    severity="info",
                    cvss_score=Decimal("0.0"),
                    cwe_id="CWE-693",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "url": root_url,
                        "header": "Permissions-Policy",
                    }),
                    remediation_summary=(
                        "Add a restrictive Permissions-Policy header (e.g., "
                        "'camera=(), microphone=(), geolocation=()') to disable unused APIs."
                    ),
                )
            )

        # 10. Missing or invalid RFC 9116 /.well-known/security.txt (soft-404 immune)
        if not security_txt_valid:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_security_txt",
                    asset_value=base_url,
                    location=security_txt_url,
                    title="Missing /.well-known/security.txt Disclosure Policy",
                    severity="info",
                    cvss_score=Decimal("0.0"),
                    cwe_id="CWE-1059",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "url": security_txt_url,
                        "status_code": security_txt_status,
                        "rfc9116_valid": False,
                    }),
                    remediation_summary=(
                        "Publish an RFC 9116 /.well-known/security.txt plain-text policy "
                        "containing at least one valid 'Contact:' directive."
                    ),
                )
            )

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(asset,),
            findings=tuple(findings),
            duration_ms=duration_ms,
            error=None,
        )
