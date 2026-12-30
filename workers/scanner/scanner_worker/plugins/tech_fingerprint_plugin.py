"""Deterministic passive HTTP technology fingerprinting plugin (Phase 2 probe)."""

import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    DEFAULT_MAX_RESPONSE_BYTES,
    read_capped_stream,
    redact_dict,
    redact_text,
)

USER_AGENT = "SecScan-ScannerWorker/1.0 (+https://secscan.io/responsible-scanning)"
_MAX_STACK_TAGS = 10

_PRODUCT_VERSION_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9._-]*/\d+(?:\.\d+)*\b")
_NUMERIC_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)*\b")
_WP_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name\s*=\s*["']generator["'][^>]+content\s*=\s*["'][^"']*wordpress""",
    re.IGNORECASE,
)
_NEXT_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name\s*=\s*["']generator["'][^>]+content\s*=\s*["'][^"']*next\.?js""",
    re.IGNORECASE,
)
_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def extract_html_title(html_snippet: str) -> str | None:
    """Extract and sanitize a bounded single-line HTML <title> value if present."""
    match = _HTML_TITLE_RE.search(html_snippet[:65_536])
    if match is None:
        return None
    collapsed = " ".join(match.group(1).split()).strip()
    if not collapsed:
        return None
    return redact_text(collapsed, max_length=200)


@dataclass(frozen=True)
class TechFingerprintResult:
    """Canonical deduplicated technology tags and explicit version disclosures."""

    tech_stack: tuple[str, ...]
    disclosed_versions: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class TechProbeResponse:
    """Bounded read-only HTTP response returned by TechProbeClientProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body_text: str
    url: str


@runtime_checkable
class TechProbeClientProtocol(Protocol):
    """Injectable single-hop read-only GET client for TechFingerprintPlugin."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float = 8.0,
    ) -> TechProbeResponse:
        """Issue one pinned-IP GET request capped at 2 MiB (no auto-redirects)."""


class HttpxTechProbeClient:
    """Pinned-IP httpx GET client with ASCII str SNI and 2 MiB streaming body cap."""

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._transport = transport
        self._max_bytes = max_bytes

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float = 8.0,
    ) -> TechProbeResponse:
        parsed = urlsplit(url)
        scheme: Literal["https", "http"] = "https" if parsed.scheme == "https" else "http"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap expects ASCII str for sni_hostname (never bytes).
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
                    "Accept": "text/html,application/xhtml+xml,application/json;q=0.5,*/*;q=0.1",
                },
                extensions=extensions,
            ) as response:
                body_bytes, _truncated = await read_capped_stream(
                    response,
                    max_bytes=self._max_bytes,
                )
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return TechProbeResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body_text=body_bytes.decode("utf-8", errors="replace"),
                    url=url,
                )


def _normalize_header_pairs(
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    if isinstance(headers, Mapping):
        return [(str(k), str(v)) for k, v in headers.items()]
    return [(str(k), str(v)) for k, v in headers]


def _values_for(pairs: Sequence[tuple[str, str]], header_name: str) -> list[str]:
    lower = header_name.lower()
    return [val for key, val in pairs if key.lower() == lower]


def _extract_cookie_names(pairs: Sequence[tuple[str, str]]) -> set[str]:
    names: set[str] = set()
    for raw_cookie in _values_for(pairs, "Set-Cookie"):
        first = raw_cookie.split(";", 1)[0].strip()
        if "=" in first:
            cookie_name = first.split("=", 1)[0].strip().lower()
            if cookie_name:
                names.add(cookie_name)
    return names


def fingerprint_http_response(
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
    html_snippet: str = "",
) -> TechFingerprintResult:
    """Classify web server, CDN, framework, CMS, and explicit version banner disclosures."""
    pairs = _normalize_header_pairs(headers)
    header_keys = {key.lower() for key, _ in pairs}
    server_vals = _values_for(pairs, "Server")
    powered_vals = _values_for(pairs, "X-Powered-By")
    aspnet_ver_vals = _values_for(pairs, "X-AspNet-Version")
    via_vals = _values_for(pairs, "Via")

    server_joined = " ".join(server_vals).lower()
    powered_joined = " ".join(powered_vals).lower()
    via_joined = " ".join(via_vals).lower()
    cookie_names = _extract_cookie_names(pairs)
    html_bounded = html_snippet[:131_072]
    html_lower = html_bounded.lower()

    tags: set[str] = set()

    # 1. Web servers / Reverse proxies / CDNs
    if "nginx" in server_joined:
        tags.add("nginx")
    if "apache" in server_joined:
        tags.add("apache")
    if "caddy" in server_joined:
        tags.add("caddy")
    if "microsoft-iis" in server_joined:
        tags.add("iis")
    if "cloudflare" in server_joined or "cf-ray" in header_keys:
        tags.add("cloudflare")
    if "x-amz-cf-id" in header_keys or "cloudfront" in via_joined:
        tags.add("cloudfront")
    if "x-vercel-id" in header_keys or "vercel" in server_joined:
        tags.add("vercel")
    if "x-nf-request-id" in header_keys or "netlify" in server_joined:
        tags.add("netlify")

    # 2. App frameworks & CMS
    if (
        "next.js" in powered_joined
        or "/_next/static/" in html_bounded
        or "__next_data__" in html_lower
        or _NEXT_GENERATOR_RE.search(html_bounded) is not None
    ):
        tags.add("nextjs")
    if "/_nuxt/" in html_bounded or "__nuxt__" in html_lower or "window.__nuxt__" in html_lower:
        tags.add("nuxt")
    if (
        "wp-content/" in html_lower
        or "wp-includes/" in html_lower
        or _WP_GENERATOR_RE.search(html_bounded) is not None
    ):
        tags.add("wordpress")
    if "laravel_session" in cookie_names:
        tags.add("laravel")
    if "csrftoken" in cookie_names and (
        "csrfmiddlewaretoken" in html_lower
        or "django" in powered_joined
        or "django" in html_lower
    ):
        tags.add("django")
    if "fastapi" in powered_joined or "fastapi" in server_joined or "fastapi" in html_lower:
        tags.add("fastapi")
    if "express" in powered_joined:
        tags.add("express")
    if "php" in powered_joined or "phpsessid" in cookie_names:
        tags.add("php")
    if (
        "asp.net" in powered_joined
        or "x-aspnet-version" in header_keys
        or "asp.net_sessionid" in cookie_names
    ):
        tags.add("aspnet")
    if "x-shopify-stage" in header_keys or "cdn.shopify.com" in html_lower:
        tags.add("shopify")

    # 3. High-precision explicit semantic version disclosure (zero bare-product false positives!)
    disclosed: list[tuple[str, str]] = []
    for sv in server_vals:
        cleaned = sv.strip()
        if cleaned and _PRODUCT_VERSION_RE.search(cleaned) is not None:
            disclosed.append(("Server", redact_text(cleaned, max_length=120)))
    for pv in powered_vals:
        cleaned = pv.strip()
        if cleaned and _PRODUCT_VERSION_RE.search(cleaned) is not None:
            disclosed.append(("X-Powered-By", redact_text(cleaned, max_length=120)))
    for av in aspnet_ver_vals:
        cleaned = av.strip()
        if cleaned and _NUMERIC_VERSION_RE.search(cleaned) is not None:
            disclosed.append(("X-AspNet-Version", redact_text(cleaned, max_length=120)))

    return TechFingerprintResult(
        tech_stack=tuple(sorted(tags)[:_MAX_STACK_TAGS]),
        disclosed_versions=tuple(disclosed),
    )


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


class TechFingerprintPlugin(BaseScannerPlugin):
    """Phase 2 passive HTTP technology fingerprinting feeding assets and AI triage."""

    plugin_id = "tech_fingerprint"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "probe"
    timeout_seconds = 15.0

    def __init__(
        self,
        *,
        client: TechProbeClientProtocol | None = None,
        emit_version_disclosure: bool = True,
    ) -> None:
        self._client: TechProbeClientProtocol = (
            client if client is not None else HttpxTechProbeClient()
        )
        self._emit_version_disclosure = emit_version_disclosure

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        base_url = _format_base_url(ctx.scheme, ctx.hostname, ctx.port)
        root_url = f"{base_url}/"

        if ctx.rate_limiter is not None:
            await ctx.rate_limiter.acquire()

        try:
            resp = await self._client.get(
                url=root_url,
                hostname=ctx.hostname,
                ip_address=ctx.resolved_ips[0],
                timeout_seconds=min(ctx.timeout_seconds, 8.0),
            )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"Tech fingerprint fetch error: {type(exc).__name__}", 250),
                status="error",
            )

        if ctx.rate_limiter is not None:
            retry_after_vals = _values_for(resp.headers, "Retry-After")
            ctx.rate_limiter.record_response(
                resp.status_code,
                retry_after_vals[0] if retry_after_vals else None,
            )

        fp = fingerprint_http_response(resp.headers, resp.body_text)
        page_title = extract_html_title(resp.body_text)

        # Merge detected stack tags into shared ctx.tech_stack_map for downstream AI triage.
        host_key = ctx.hostname.strip().lower()
        existing = set(ctx.tech_stack_map.get(host_key, []))
        merged_stack = sorted(existing | set(fp.tech_stack))[:_MAX_STACK_TAGS]
        ctx.tech_stack_map[host_key] = merged_stack

        asset = DiscoveredAsset(
            asset_type="http_service",
            value=base_url,
            ip_addresses=ctx.resolved_ips,
            ports=(ctx.port,),
            tech_stack=tuple(merged_stack),
            http_status=resp.status_code,
            page_title=page_title,
        )

        findings: list[UnifiedFinding] = []
        if self._emit_version_disclosure and fp.disclosed_versions:
            disclosed_map = {hdr: val for hdr, val in fp.disclosed_versions}
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="tech_version_disclosure",
                    asset_value=base_url,
                    location=root_url,
                    title="Explicit Software Version Disclosed in HTTP Response Headers",
                    severity="low",
                    cvss_score=Decimal("3.1"),
                    cwe_id="CWE-200",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "url": root_url,
                        "status_code": resp.status_code,
                        "disclosed_headers": disclosed_map,
                        "detected_tech_stack": merged_stack,
                    }),
                    remediation_summary=(
                        "Suppress explicit version strings in Server, X-Powered-By, and "
                        "X-AspNet-Version headers at your web server or edge proxy."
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
            status="ok",
        )
