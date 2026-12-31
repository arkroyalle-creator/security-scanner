"""Passive JavaScript secret, source map, and internal API endpoint analyzer (Phase 3 scan).

Security & Architectural Guarantees:
- INV-01: Strictly same-scope script & source-map fetching only (zero third-party CDNs).
- INV-06: Redaction-at-edge in worker RAM (`<first_4>...[REDACTED]`); raw secrets are never
          stored in findings, evidence dicts, logs, or exceptions.
- INV-07/INV-10: Max 5 scripts/host, streamed body caps (2 MiB JS/HTML, 64 KiB .js.map),
          pinned-IP requests with ASCII str SNI, and AdaptiveWafRateLimiter pacing.
"""

import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    Severity,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HostResolverProtocol,
    SSRFBlockedError,
    read_capped_stream,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
)
from scanner_worker.plugins.subfinder_plugin import is_in_scope_subdomain

USER_AGENT = "SecScan-ScannerWorker/1.0 (+https://secscan.io/responsible-scanning)"
MAX_SCRIPTS_PER_HOST = 5
MAX_SECRET_MATCHES_PER_SCRIPT = 10
MAX_ENDPOINTS_PER_HOST = 25
HTML_PAGE_MAX_BYTES = 524_288  # 512 KiB for HTML root responses (INV-10)
JS_BUNDLE_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per large SPA JS bundle (INV-10)
JS_SCAN_TOTAL_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB cumulative JS budget per scan (INV-10)
MAX_SOURCEMAP_BYTES = 65_536
_SOURCEMAP_TAIL_BYTES = 4096

_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE | re.DOTALL,
)
_SOURCEMAP_DIRECTIVE_RE = re.compile(
    r"""//[#@]\s*sourceMappingURL\s*=\s*["']?([^\s"'<>]+)["']?""",
    re.IGNORECASE,
)
_API_ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api/v\d+/[A-Za-z0-9._/{}-]+|api/[A-Za-z0-9._/{}-]{2,}|rest/[A-Za-z0-9._/{}-]{2,}|b2b/[A-Za-z0-9._/{}-]{2,}|graphql(?:/[A-Za-z0-9._-]+)?|internal/[A-Za-z0-9._/{}-]+|admin/[A-Za-z0-9._/{}-]+)(?:[?#][^"'`\s]*)?)["'`]"""
)

# High-confidence secret patterns assembled via concatenation (PUSH_PROTECTION_CLEAN).
_AWS_KEY_PREFIX = "AK" + "IA"
_STRIPE_LIVE_PREFIX = "sk_" + "live_"
_GH_PREFIXES = "|".join(("gh" + "p", "gh" + "o", "gh" + "u", "gh" + "s", "gh" + "r"))
_SLACK_PREFIXES = "|".join(("xox" + "b", "xox" + "p", "xox" + "a", "xox" + "r"))
_GOOGLE_KEY_PREFIX = "AI" + "za"
_PEM_BEGIN = "-----" + "BEGIN "
_PEM_END_LABEL = "PRIVATE KEY" + "-----"

_SECRET_RULES: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    (
        "aws_access_key_id",
        "critical",
        re.compile(r"\b(" + _AWS_KEY_PREFIX + r"[0-9A-Z]{16})\b"),
    ),
    (
        "stripe_live_secret_key",
        "critical",
        re.compile(r"\b(" + _STRIPE_LIVE_PREFIX + r"[0-9a-zA-Z]{16,})\b"),
    ),
    (
        "github_access_token",
        "critical",
        re.compile(r"\b((?:" + _GH_PREFIXES + r")_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "private_key_pem",
        "critical",
        re.compile(
            r"(" + _PEM_BEGIN + r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?" + _PEM_END_LABEL + r")"
        ),
    ),
    (
        "slack_token",
        "high",
        re.compile(r"\b((?:" + _SLACK_PREFIXES + r")-[0-9A-Za-z-]{10,})\b"),
    ),
    (
        "google_api_key",
        "high",
        re.compile(r"\b(" + _GOOGLE_KEY_PREFIX + r"[0-9A-Za-z_-]{35})\b"),
    ),
)


@dataclass(frozen=True)
class RedactedSecretMatch:
    """In-RAM redacted secret finding (NEVER holds the raw matched token)."""

    secret_type: str
    severity: Severity
    masked_value: str
    line_number: int


@dataclass(frozen=True)
class JsFetchResponse:
    """Bounded read-only HTTP response returned by JsFetcherProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool
    url: str


@runtime_checkable
class JsFetcherProtocol(Protocol):
    """Injectable single-hop read-only HTTP GET client for JsAnalyzerPlugin."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        timeout_seconds: float = 8.0,
    ) -> JsFetchResponse:
        """Issue one pinned-IP GET request capped at max_bytes (no auto-redirects)."""


class HttpxJsFetcher:
    """Pinned-IP httpx GET client with ASCII str SNI and streaming body cap."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        timeout_seconds: float = 8.0,
    ) -> JsFetchResponse:
        parsed = urlsplit(url)
        scheme: Literal["https", "http"] = "https" if parsed.scheme == "https" else "http"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        query_suffix = f"?{parsed.query}" if parsed.query else ""
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}{query_suffix}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap requires ASCII str for sni_hostname (never bytes).
        sni_host = hostname.encode("idna").decode("ascii")
        extensions: dict[str, object] = {"sni_hostname": sni_host} if scheme == "https" else {}

        timeout = httpx.Timeout(min(timeout_seconds, 8.0), connect=min(timeout_seconds, 4.0))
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
                    "Accept": (
                        "text/html,application/javascript,text/javascript,"
                        "application/json;q=0.5,*/*;q=0.1"
                    ),
                },
                extensions=extensions,
            ) as response:
                body, truncated = await read_capped_stream(response, max_bytes=max_bytes)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return JsFetchResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body=body,
                    truncated=truncated,
                    url=url,
                )


def _normalize_host(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().rstrip(".")
    if not cleaned:
        return None
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def _is_same_scope_host(
    candidate_host: str,
    *,
    target_host: str | None,
    root_domain: str,
) -> bool:
    norm_candidate = _normalize_host(candidate_host)
    if norm_candidate is None:
        return False
    if target_host is not None and norm_candidate == target_host:
        return True
    norm_root = _normalize_host(root_domain)
    if norm_root is None:
        return False
    if norm_candidate == norm_root:
        return True
    return is_in_scope_subdomain(norm_candidate, norm_root) is not None


def _strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def extract_same_scope_script_urls(
    html: str,
    base_url: str,
    root_domain: str,
    *,
    max_scripts: int = MAX_SCRIPTS_PER_HOST,
) -> list[str]:
    """Extract deduplicated same-scope http/https <script src=...> URLs capped at max_scripts."""
    if max_scripts <= 0 or not html:
        return []

    target_host = _normalize_host(urlsplit(base_url).hostname)
    seen: set[str] = set()
    urls: list[str] = []

    for match in _SCRIPT_SRC_RE.finditer(html):
        raw_src = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        if not raw_src:
            continue
        lower_src = raw_src.lower()
        if lower_src.startswith(("javascript:", "data:", "blob:", "mailto:", "vbscript:")):
            continue

        resolved = _strip_fragment(urljoin(base_url, raw_src))
        parsed = urlsplit(resolved)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if not _is_same_scope_host(
            parsed.hostname,
            target_host=target_host,
            root_domain=root_domain,
        ):
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        urls.append(resolved)
        if len(urls) >= max_scripts:
            break

    return urls


def scan_js_for_secrets(js_text: str) -> list[RedactedSecretMatch]:
    """Detect high-confidence secrets in JS and mask them in RAM immediately (INV-06)."""
    if not js_text:
        return []

    matches: list[RedactedSecretMatch] = []
    seen: set[tuple[str, str, int]] = set()

    for secret_type, severity, pattern in _SECRET_RULES:
        for m in pattern.finditer(js_text):
            raw_token = m.group(1)
            masked_value = f"{raw_token[:4]}...[REDACTED]"
            line_number = js_text.count("\n", 0, m.start()) + 1
            dedup_key = (secret_type, masked_value, line_number)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            matches.append(
                RedactedSecretMatch(
                    secret_type=secret_type,
                    severity=severity,
                    masked_value=masked_value,
                    line_number=line_number,
                )
            )
            if len(matches) >= MAX_SECRET_MATCHES_PER_SCRIPT:
                return matches

    return matches


def extract_sourcemap_url(
    js_text: str,
    script_url: str,
    headers: Mapping[str, str],
    root_domain: str,
) -> str | None:
    """Resolve a same-scope .js.map URL from SourceMap/X-SourceMap header or trailing directive."""
    ref: str | None = None
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for hdr_name in ("sourcemap", "x-sourcemap"):
        val = lower_headers.get(hdr_name, "").strip()
        if val:
            ref = val
            break

    if ref is None and js_text:
        tail = js_text[-_SOURCEMAP_TAIL_BYTES:]
        directive_matches = list(_SOURCEMAP_DIRECTIVE_RE.finditer(tail))
        if directive_matches:
            ref = directive_matches[-1].group(1).strip()

    if not ref:
        return None
    if ref.lower().startswith(("data:", "javascript:", "blob:", "mailto:")):
        return None

    resolved = _strip_fragment(urljoin(script_url, ref))
    parsed = urlsplit(resolved)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None

    script_host = _normalize_host(urlsplit(script_url).hostname)
    if not _is_same_scope_host(
        parsed.hostname,
        target_host=script_host,
        root_domain=root_domain,
    ):
        return None
    return resolved


def is_valid_sourcemap_json(body_bytes: bytes) -> bool:
    """Return True only for valid JSON source maps with integer 'version' and list 'sources'."""
    return _count_sourcemap_sources(body_bytes) is not None


def _count_sourcemap_sources(body_bytes: bytes) -> int | None:
    if not body_bytes:
        return None
    try:
        parsed = json.loads(body_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    version = parsed.get("version")
    sources = parsed.get("sources")
    if isinstance(version, bool) or not isinstance(version, int):
        return None
    if not isinstance(sources, list):
        return None
    return len(sources)


def extract_api_endpoints(
    js_text: str,
    *,
    max_endpoints: int = MAX_ENDPOINTS_PER_HOST,
) -> list[str]:
    """Extract deduplicated, sorted internal API route paths from quoted JS literals."""
    if not js_text or max_endpoints <= 0:
        return []

    found: set[str] = set()
    for match in _API_ENDPOINT_RE.finditer(js_text):
        raw_path = match.group(1)
        clean_path = raw_path.split("?", 1)[0].split("#", 1)[0].strip()
        if clean_path and len(clean_path) <= 200:
            found.add(clean_path)

    return sorted(found)[:max_endpoints]


def _header_map(headers: tuple[tuple[str, str], ...]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for key, val in headers:
        lower = key.lower()
        if lower not in mapped:
            mapped[lower] = val
    return mapped


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


class JsAnalyzerPlugin(BaseScannerPlugin):
    """Phase 3 passive JavaScript secret, source map, and API endpoint analyzer."""

    plugin_id = "js_analyzer"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "scan"
    timeout_seconds = 25.0

    def __init__(
        self,
        *,
        fetcher: JsFetcherProtocol | None = None,
        host_resolver: HostResolverProtocol | None = None,
        max_scripts_per_host: int = MAX_SCRIPTS_PER_HOST,
    ) -> None:
        self._fetcher: JsFetcherProtocol = (
            fetcher if fetcher is not None else HttpxJsFetcher()
        )
        self._host_resolver = host_resolver
        self._max_scripts = max_scripts_per_host

    async def _resolve_ip_for_host(self, host: str, ctx: PluginContext) -> str | None:
        norm_host = _normalize_host(host)
        target_norm = _normalize_host(ctx.hostname)
        if norm_host is None:
            return None
        if norm_host == target_norm:
            return ctx.resolved_ips[0]
        try:
            ips = await resolve_and_validate_host(
                norm_host,
                resolver=self._host_resolver,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
        except SSRFBlockedError:
            return None
        return ips[0] if ips else None

    async def _safe_fetch(
        self,
        *,
        url: str,
        ctx: PluginContext,
        max_bytes: int,
    ) -> JsFetchResponse | None:
        parsed = urlsplit(url)
        host = _normalize_host(parsed.hostname)
        if host is None:
            return None
        ip_address = await self._resolve_ip_for_host(host, ctx)
        if ip_address is None:
            return None

        if ctx.rate_limiter is not None:
            await ctx.rate_limiter.acquire()
        try:
            resp = await self._fetcher.get(
                url=url,
                hostname=host,
                ip_address=ip_address,
                max_bytes=max_bytes,
                timeout_seconds=min(ctx.timeout_seconds, 8.0),
            )
        except (httpx.HTTPError, OSError, TimeoutError):
            return None

        if ctx.rate_limiter is not None:
            retry_after = _header_map(resp.headers).get("retry-after")
            ctx.rate_limiter.record_response(resp.status_code, retry_after)
        return resp

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        base_url = _format_base_url(ctx.scheme, ctx.hostname, ctx.port)
        root_url = f"{base_url}/"

        root_resp = await self._safe_fetch(
            url=root_url,
            ctx=ctx,
            max_bytes=HTML_PAGE_MAX_BYTES,
        )
        if root_resp is None or root_resp.status_code >= 400:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
                status="ok",
            )

        html_text = root_resp.body.decode("utf-8", errors="replace")
        script_urls = extract_same_scope_script_urls(
            html_text,
            root_url,
            ctx.hostname,
            max_scripts=self._max_scripts,
        )

        findings: list[UnifiedFinding] = []
        discovered_endpoints: set[str] = set()
        endpoint_sources: list[str] = []
        total_js_bytes_read = 0

        for script_url in script_urls:
            remaining_scan_budget = JS_SCAN_TOTAL_MAX_BYTES - total_js_bytes_read
            if remaining_scan_budget <= 0:
                break
            per_script_cap = min(JS_BUNDLE_MAX_BYTES, remaining_scan_budget)
            js_resp = await self._safe_fetch(
                url=script_url,
                ctx=ctx,
                max_bytes=per_script_cap,
            )
            if js_resp is None or js_resp.status_code != 200:
                continue
            total_js_bytes_read += len(js_resp.body)

            js_text = js_resp.body.decode("utf-8", errors="replace")

            # 1. Secret detection with strict INV-06 RAM redaction
            secret_matches = scan_js_for_secrets(js_text)
            grouped: dict[str, list[RedactedSecretMatch]] = {}
            for item in secret_matches:
                grouped.setdefault(item.secret_type, []).append(item)

            for secret_type, group in grouped.items():
                sev = group[0].severity
                cvss = Decimal("9.4") if sev == "critical" else Decimal("7.5")
                safe_matches = [
                    {
                        "masked_value": m.masked_value,
                        "line_number": m.line_number,
                    }
                    for m in group
                ]
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="js_exposed_secret",
                        asset_value=base_url,
                        location=script_url,
                        title=f"Hardcoded Client-Side Secret Exposed in JavaScript ({secret_type})",
                        severity=sev,
                        cvss_score=cvss,
                        cwe_id="CWE-798",
                        owasp_category="A02:2021",
                        evidence=redact_dict(
                            {
                                "script_url": redact_text(script_url, max_length=300),
                                "secret_type": secret_type,
                                "match_count": len(safe_matches),
                                "matches": safe_matches,
                            }
                        ),
                        remediation_summary=(
                            "Revoke and rotate the exposed credential immediately, remove it "
                            "from client-side JavaScript bundles, and proxy privileged API "
                            "calls through a backend service."
                        ),
                    )
                )

            # 2. Same-scope source map exposure check (capped at 64 KiB)
            sourcemap_url = extract_sourcemap_url(
                js_text,
                script_url,
                _header_map(js_resp.headers),
                ctx.hostname,
            )
            if sourcemap_url is not None:
                map_resp = await self._safe_fetch(
                    url=sourcemap_url,
                    ctx=ctx,
                    max_bytes=MAX_SOURCEMAP_BYTES,
                )
                if map_resp is not None and map_resp.status_code == 200:
                    source_count = _count_sourcemap_sources(map_resp.body)
                    if source_count is not None:
                        findings.append(
                            UnifiedFinding(
                                plugin_id=self.plugin_id,
                                check_id="js_sourcemap_exposed",
                                asset_value=base_url,
                                location=sourcemap_url,
                                title="Publicly Accessible JavaScript Source Map (.js.map)",
                                severity="medium",
                                cvss_score=Decimal("5.3"),
                                cwe_id="CWE-540",
                                owasp_category="A05:2021",
                                evidence=redact_dict(
                                    {
                                        "script_url": redact_text(script_url, max_length=300),
                                        "sourcemap_url": redact_text(
                                            sourcemap_url,
                                            max_length=300,
                                        ),
                                        "source_count": source_count,
                                    }
                                ),
                                remediation_summary=(
                                    "Disable public .js.map deployment in production builds or "
                                    "upload source maps exclusively to your private error "
                                    "tracking platform."
                                ),
                            )
                        )

            # 3. Internal API endpoint inventory discovery (info, 0 score penalty)
            script_endpoints = extract_api_endpoints(js_text, max_endpoints=MAX_ENDPOINTS_PER_HOST)
            if script_endpoints:
                discovered_endpoints.update(script_endpoints)
                endpoint_sources.append(redact_text(script_url, max_length=300))

        if discovered_endpoints:
            sorted_endpoints = sorted(discovered_endpoints)[:MAX_ENDPOINTS_PER_HOST]
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="js_internal_endpoints_discovered",
                    asset_value=base_url,
                    location=root_url,
                    title="Internal API Endpoints Referenced in Client-Side JavaScript",
                    severity="info",
                    cvss_score=Decimal("0.0"),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021",
                    evidence=redact_dict(
                        {
                            "endpoint_count": len(sorted_endpoints),
                            "endpoints": sorted_endpoints,
                            "script_urls": endpoint_sources[:MAX_SCRIPTS_PER_HOST],
                        }
                    ),
                    remediation_summary=(
                        "Audit discovered internal and administrative API paths to confirm "
                        "strict server-side authentication and authorization on every route."
                    ),
                )
            )

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(),
            findings=tuple(findings),
            duration_ms=duration_ms,
            error=None,
            status="ok",
        )
