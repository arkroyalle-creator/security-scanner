"""Bounded passive same-origin web-app surface, CORS, cookie, CSP & docs auditor (Phase 3 scan).

Security & Architectural Guarantees:
- INV-01: Requires verified domain ownership (`requires_verified_domain = True`), strictly
          same-origin GET-only crawl (zero form submissions, zero external host fetches).
- ADR-007: Pinned-IP HTTP connections with ASCII `str` SNI (`follow_redirects=False`).
- INV-06: Redaction-at-edge in worker RAM (`cookie_name=<REDACTED>`, redacted HTML comments
          and secret tokens). Raw secrets and cookie values are NEVER stored in evidence.
- INV-07/INV-10: Bounded crawl (`MAX_CRAWL_PAGES = 15`), per-response body cap (`512 KiB`),
          total plugin timeout budget (`<= 25s`), soft-404 baseline immunity, and
          `AdaptiveWafRateLimiter` pacing.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    Severity,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    HostResolverProtocol,
    SSRFBlockedError,
    WafThrottlingAbortError,
    read_capped_stream,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
)
from scanner_worker.urlnorm import normalize_url

USER_AGENT = "SecScanBot/1.0 (+https://secscan.ai/responsible-scanning)"
MAX_CRAWL_PAGES = 15
MAX_DIR_PROBES = 12
MAX_SURFACE_BODY_BYTES = 524_288  # 512 KiB (INV-10)
MAX_SOURCEMAP_BYTES = 65_536
MAX_SOURCEMAP_PROBES = 5
MAX_CORS_API_PROBES = 4
PLUGIN_TIMEOUT_BUDGET_SECONDS = 25.0
CORS_PROBE_ORIGIN = "https://secscan-cors-probe.invalid"

_CURATED_DIR_PATHS: tuple[str, ...] = (
    "/ftp",
    "/encryptionkeys",
    "/backup",
    "/logs",
    "/uploads",
    "/static/",
)
_SENSITIVE_DIR_KEYWORDS: tuple[str, ...] = (
    "key",
    "encryption",
    "secret",
    "backup",
    "dump",
    "log",
    "private",
    "ftp",
    "config",
    "db",
)
_REDIRECT_STATUSES = frozenset({301, 302, 307, 308})
_ROBOTS_DISALLOW_RE = re.compile(r"(?im)^\s*Disallow\s*:\s*([^\s#]+)")
_APACHE_NGINX_INDEX_RE = re.compile(
    r"<(?:title|h1)\b[^>]*>\s*index\s+of\s*/",
    re.IGNORECASE,
)
_PYTHON_DIR_LISTING_RE = re.compile(
    r"<title\b[^>]*>\s*directory\s+listing\s+for\s*/",
    re.IGNORECASE,
)
_SERVE_INDEX_TITLE_RE = re.compile(
    r"<title\b[^>]*>\s*listing\s+directory\s*/",
    re.IGNORECASE,
)
_SERVE_INDEX_DOM_RE = re.compile(
    r"""(?:class\s*=\s*["'][^"']*view-tiles[^"']*["']|id\s*=\s*["']files["'])""",
    re.IGNORECASE,
)

_API_PATH_PREFIXES = ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/")
_API_DOCS_PROBE_PATHS: tuple[str, ...] = (
    "/api-docs",
    "/api-docs/",
    "/swagger",
    "/swagger-ui/",
    "/swagger.json",
    "/openapi.json",
    "/v3/api-docs",
    "/graphql",
)
_AUTH_COOKIE_NAME_RE = re.compile(
    r"(sess|sid|token|jwt|auth|csrf|xsrf|login|user)",
    re.IGNORECASE,
)
_HTML_SNIFF_PREFIXES = (b"<!doctype html", b"<html", b"<head", b"<body")

_ROBOTS_PATH_RE = re.compile(r"(?im)^\s*(?:Disallow|Allow)\s*:\s*([^\s#]+)")
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_A_HREF_RE = re.compile(
    r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE | re.DOTALL,
)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_FORM_ACTION_ATTR_RE = re.compile(
    r"""\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
_LINK_HREF_RE = re.compile(
    r"""<link\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE | re.DOTALL,
)
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE | re.DOTALL,
)
_IFRAME_SRC_RE = re.compile(
    r"""<iframe\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE | re.DOTALL,
)
_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*?\btype\s*=\s*(?:"password"|'password'|password\b)[^>]*>""",
    re.IGNORECASE | re.DOTALL,
)
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_SENSITIVE_COMMENT_KW_RE = re.compile(
    r"(?i)\b(?:todo|fixme|password|passwd|secret|token|apikey|api_key|admin|staging|internal)\b|/api/",
)
_SOURCEMAP_DIRECTIVE_RE = re.compile(
    r"""//[#@]\s*sourceMappingURL\s*=\s*["']?([^\s"'<>]+)["']?""",
    re.IGNORECASE,
)
_DOCS_HTML_MARKERS: tuple[str, ...] = (
    "swagger-ui",
    "swaggeruibundle",
    "redoc",
    "graphiql",
    "graphql playground",
    "graphql-playground",
    "altair-graphql",
    "openapi",
)
_SKIP_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".pdf",
        ".zip",
        ".mp4",
        ".mp3",
        ".css",
    }
)


@dataclass(frozen=True)
class SurfaceFetchResponse:
    """Bounded passive HTTP response returned by SurfaceFetcherProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool
    url: str


@dataclass(frozen=True)
class _Soft404Baseline:
    status_code: int
    body_len: int
    body_sha256: str
    is_catchall_200: bool
    is_html: bool
    has_dir_marker: bool = False


@runtime_checkable
class SurfaceFetcherProtocol(Protocol):
    """Injectable pinned-IP read-only HTTP GET client for WebAppSurfacePlugin."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        max_bytes: int = MAX_SURFACE_BODY_BYTES,
        timeout_seconds: float = 6.0,
    ) -> SurfaceFetchResponse:
        """Issue one non-redirecting pinned-IP GET request capped at max_bytes."""


class HttpxSurfaceFetcher:
    """Pinned-IP, no-redirect, ASCII-SNI, 512 KiB body-capped httpx GET client."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        max_bytes: int = MAX_SURFACE_BODY_BYTES,
        timeout_seconds: float = 6.0,
    ) -> SurfaceFetchResponse:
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

        headers: dict[str, str] = {
            "Host": host_header,
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json,application/javascript,*/*;q=0.1",
        }
        if extra_headers:
            headers.update(extra_headers)

        timeout = httpx.Timeout(min(timeout_seconds, 6.0), connect=min(timeout_seconds, 3.5))
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            transport=self._transport,
        ) as client:
            async with client.stream(
                "GET",
                pinned_url,
                headers=headers,
                extensions=extensions,
            ) as response:
                body, truncated = await read_capped_stream(response, max_bytes=max_bytes)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return SurfaceFetchResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body=body,
                    truncated=truncated,
                    url=url,
                )


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def _header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    target = name.lower()
    return [val for key, val in headers if key.lower() == target]


def _first_header(headers: tuple[tuple[str, str], ...], name: str) -> str:
    vals = _header_values(headers, name)
    return vals[0] if vals else ""


def _content_type_mime(headers: tuple[tuple[str, str], ...]) -> str:
    raw = _first_header(headers, "content-type")
    return raw.split(";", 1)[0].strip().lower()


def _is_html_response(resp: SurfaceFetchResponse) -> bool:
    mime = _content_type_mime(resp.headers)
    if mime in {"text/html", "application/xhtml+xml"}:
        return True
    head = resp.body[:256].lstrip().lower()
    if any(head.startswith(prefix) for prefix in _HTML_SNIFF_PREFIXES):
        return True
    return head.startswith(b"<!--") and b"<html" in head


def _is_json_response(resp: SurfaceFetchResponse) -> bool:
    mime = _content_type_mime(resp.headers)
    return mime == "application/json" or mime.endswith("+json")


def _build_baseline(resp: SurfaceFetchResponse) -> _Soft404Baseline:
    is_html = _is_html_response(resp)
    has_dir_marker = False
    if resp.status_code == 200 and is_html:
        has_dir_marker = (
            _match_directory_listing_marker(resp.body.decode("utf-8", errors="replace"))
            is not None
        )
    return _Soft404Baseline(
        status_code=resp.status_code,
        body_len=len(resp.body),
        body_sha256=hashlib.sha256(resp.body).hexdigest(),
        is_catchall_200=(resp.status_code == 200),
        is_html=is_html,
        has_dir_marker=has_dir_marker,
    )


def _is_soft_404(resp: SurfaceFetchResponse, baseline: _Soft404Baseline | None) -> bool:
    if baseline is None or not baseline.is_catchall_200:
        return False
    if hashlib.sha256(resp.body).hexdigest() == baseline.body_sha256:
        return True
    if baseline.is_html and _is_html_response(resp):
        tolerance = max(128, int(baseline.body_len * 0.20))
        if abs(len(resp.body) - baseline.body_len) <= tolerance:
            return True
    return False


def _extract_attr_values(pattern: re.Pattern[str], html: str) -> list[str]:
    results: list[str] = []
    for match in pattern.finditer(html):
        val = match.group(1) or match.group(2) or match.group(3) or ""
        cleaned = val.strip()
        if cleaned:
            results.append(cleaned)
    return results


def _resolve_same_origin_path(
    raw_ref: str,
    *,
    current_url: str,
    expected_scheme: str,
    expected_host: str,
    expected_port: int,
) -> str | None:
    ref = raw_ref.strip()
    if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    joined = urljoin(current_url, ref)
    parsed = urlsplit(joined)
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.scheme != expected_scheme:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host != expected_host:
        return None
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if port != expected_port:
        return None
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if "*" in path or "$" in path:
        return None
    return path


def _is_crawlable_page_path(path: str) -> bool:
    lower = path.lower()
    for ext in _SKIP_EXTS:
        if lower.endswith(ext):
            return False
    return not lower.endswith((".js", ".mjs", ".map"))


def _is_api_route(path: str) -> bool:
    lower = path.lower()
    return any(lower.startswith(prefix) for prefix in _API_PATH_PREFIXES)


def parse_csp_weaknesses(csp_header: str) -> tuple[list[str], dict[str, list[str]]]:
    """Parse a Content-Security-Policy header and return (weakness_codes, offending_directives)."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_header.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = [tok.lower() for tok in tokens[1:]]

    weaknesses: list[str] = []
    offending: dict[str, list[str]] = {}

    script_directive = "script-src" if "script-src" in directives else "default-src"
    script_tokens = directives.get(script_directive, [])
    bad_script_tokens: list[str] = []
    if "'unsafe-inline'" in script_tokens:
        weaknesses.append(f"{script_directive} allows 'unsafe-inline'")
        bad_script_tokens.append("'unsafe-inline'")
    if "'unsafe-eval'" in script_tokens:
        weaknesses.append(f"{script_directive} allows 'unsafe-eval'")
        bad_script_tokens.append("'unsafe-eval'")
    for src_val in script_tokens:
        if (
            src_val in {"*", "http:", "data:"}
            or src_val.startswith("http://")
        ):
            weaknesses.append(f"{script_directive} allows overly broad source '{src_val}'")
            if src_val not in bad_script_tokens:
                bad_script_tokens.append(src_val)
    if bad_script_tokens:
        offending[script_directive] = bad_script_tokens

    object_tokens = directives.get("object-src")
    default_tokens = directives.get("default-src", [])
    if object_tokens is None:
        if default_tokens != ["'none'"]:
            weaknesses.append("missing object-src 'none'")
            offending["object-src"] = ["<missing>"]
    elif "'none'" not in object_tokens:
        weaknesses.append("object-src is not restricted to 'none'")
        offending["object-src"] = object_tokens[:5]

    if "frame-ancestors" not in directives:
        weaknesses.append("missing frame-ancestors directive")
        offending["frame-ancestors"] = ["<missing>"]

    return (weaknesses, offending)


def parse_set_cookie_missing_flags(
    raw_header: str,
    *,
    scheme: Literal["https", "http"],
) -> tuple[str, bool, list[str], list[str]] | None:
    """Inspect a Set-Cookie header and return (name, is_auth, missing_flags, present_flags).

    Cookie value is strictly discarded immediately (INV-06).
    """
    parts = [segment.strip() for segment in raw_header.split(";") if segment.strip()]
    if not parts or "=" not in parts[0]:
        return None
    cookie_name = parts[0].split("=", 1)[0].strip()
    if not cookie_name:
        return None

    is_auth = _AUTH_COOKIE_NAME_RE.search(cookie_name) is not None
    attr_names: set[str] = set()
    samesite_val: str | None = None
    present_flags: list[str] = []

    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            key_l = k.strip().lower()
            val_l = v.strip().lower()
            attr_names.add(key_l)
            if key_l == "samesite":
                samesite_val = val_l
                present_flags.append(f"SameSite={v.strip()}")
        else:
            key_l = attr.lower()
            attr_names.add(key_l)
            if key_l in {"httponly", "secure"}:
                present_flags.append("HttpOnly" if key_l == "httponly" else "Secure")

    missing: list[str] = []
    if "httponly" not in attr_names:
        missing.append("HttpOnly")
    if "secure" not in attr_names and (scheme == "https" or is_auth):
        missing.append("Secure")
    if samesite_val is None:
        missing.append("SameSite")
    elif samesite_val == "none" and "secure" not in attr_names:
        missing.append("SameSite=None without Secure")

    return (cookie_name, is_auth, missing, present_flags)


def _detect_api_docs_or_graphql(
    resp: SurfaceFetchResponse,
    baseline: _Soft404Baseline | None,
) -> tuple[str, dict[str, Any]] | None:
    if resp.status_code != 200 or _is_soft_404(resp, baseline):
        return None

    text_body = resp.body.decode("utf-8", errors="replace")
    trimmed = text_body.lstrip()
    if trimmed.startswith("{"):
        try:
            parsed = json.loads(text_body)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if any(k in parsed for k in ("openapi", "swagger")) and "paths" in parsed:
                spec_ver = str(parsed.get("openapi") or parsed.get("swagger") or "unknown")
                paths_obj = parsed.get("paths")
                path_count = len(paths_obj) if isinstance(paths_obj, dict) else 0
                return (
                    "openapi_json",
                    {
                        "artifact": "openapi_json",
                        "spec_version": redact_text(spec_ver, max_length=32),
                        "path_count": path_count,
                    },
                )
            if "paths" in parsed and isinstance(parsed["paths"], dict) and len(parsed["paths"]) > 0:
                return (
                    "openapi_json",
                    {
                        "artifact": "openapi_json",
                        "spec_version": "unknown",
                        "path_count": len(parsed["paths"]),
                    },
                )
            if "__schema" in parsed or (
                "data" in parsed
                and isinstance(parsed["data"], dict)
                and "__schema" in parsed["data"]
            ):
                return (
                    "graphql_endpoint",
                    {
                        "artifact": "graphql_schema",
                    },
                )

    lower_body = text_body.lower()
    matched_markers = [m for m in _DOCS_HTML_MARKERS if m in lower_body]
    if matched_markers:
        if "graphiql" in matched_markers or "graphql" in " ".join(matched_markers):
            return (
                "graphql_ide",
                {"artifact": "graphql_ide", "matched_markers": matched_markers[:4]},
            )
        if any(
            m in matched_markers for m in ("swagger-ui", "swaggeruibundle", "redoc")
        ) or ("swagger" in lower_body and "openapi" in lower_body):
            return (
                "swagger_ui",
                {"artifact": "swagger_ui", "matched_markers": matched_markers[:4]},
            )

    return None


def _is_valid_sourcemap_v3(body: bytes) -> tuple[bool, int]:
    try:
        parsed = json.loads(body.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return (False, 0)
    if not isinstance(parsed, dict):
        return (False, 0)
    if parsed.get("version") != 3:
        return (False, 0)
    sources = parsed.get("sources")
    if not isinstance(sources, list):
        return (False, 0)
    return (True, len(sources))


def _match_directory_listing_marker(html: str) -> tuple[str, int] | None:
    """Return (matched_marker, listed_entry_count) for verified autoindex/serve-index pages."""
    link_count = len(_A_HREF_RE.findall(html))
    if _APACHE_NGINX_INDEX_RE.search(html) is not None:
        return ("index_of_autoindex", link_count)
    if _PYTHON_DIR_LISTING_RE.search(html) is not None:
        return ("python_directory_listing", link_count)
    if _SERVE_INDEX_TITLE_RE.search(html) is not None:
        return ("express_serve_index", link_count)
    if _SERVE_INDEX_DOM_RE.search(html) is not None and link_count >= 1:
        return ("express_serve_index_dom", link_count)
    return None


def _is_sensitive_directory_path(path: str) -> bool:
    lower = path.lower()
    return any(kw in lower for kw in _SENSITIVE_DIR_KEYWORDS)


def _canonical_dir_key(path: str) -> str:
    stripped = path.strip().rstrip("/")
    return stripped.lower() if stripped else "/"


def _is_trailing_slash_same_origin_redirect(
    *,
    location: str,
    original_url: str,
    original_path: str,
    scheme: str,
    host: str,
    port: int,
) -> str | None:
    """Allow at most one trailing-slash same-origin redirect (e.g. /ftp -> /ftp/)."""
    target_path = _resolve_same_origin_path(
        location,
        current_url=original_url,
        expected_scheme=scheme,
        expected_host=host,
        expected_port=port,
    )
    if target_path is None:
        return None
    if not original_path.endswith("/") and target_path == f"{original_path}/":
        return target_path
    return None


class WebAppSurfacePlugin(BaseScannerPlugin):
    """Deep bounded passive same-origin web-app surface auditor (10th default plugin)."""

    plugin_id = "web_app_surface"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "scan"
    requires_verified_domain = True
    timeout_seconds = PLUGIN_TIMEOUT_BUDGET_SECONDS

    def __init__(
        self,
        *,
        fetcher: SurfaceFetcherProtocol | None = None,
        host_resolver: HostResolverProtocol | None = None,
        max_crawl_pages: int = MAX_CRAWL_PAGES,
        timeout_budget_seconds: float = PLUGIN_TIMEOUT_BUDGET_SECONDS,
    ) -> None:
        self._fetcher: SurfaceFetcherProtocol = fetcher or HttpxSurfaceFetcher()
        self._host_resolver = host_resolver
        self._max_crawl_pages = max(1, min(max_crawl_pages, MAX_CRAWL_PAGES))
        self._budget_seconds = timeout_budget_seconds

    async def _resolve_ip(self, host: str, ctx: PluginContext) -> str | None:
        primary = ctx.hostname.strip().lower().rstrip(".")
        if host == primary and ctx.resolved_ips:
            return ctx.resolved_ips[0]
        try:
            ips = await resolve_and_validate_host(
                host,
                resolver=self._host_resolver,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
            return ips[0] if ips else None
        except SSRFBlockedError:
            return None

    async def _fetch(
        self,
        *,
        url: str,
        host: str,
        ip_address: str,
        ctx: PluginContext,
        deadline: float,
        extra_headers: Mapping[str, str] | None = None,
        max_bytes: int = MAX_SURFACE_BODY_BYTES,
    ) -> SurfaceFetchResponse | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0.25:
            return None
        if ctx.rate_limiter is not None:
            await ctx.rate_limiter.acquire()
        try:
            resp = await self._fetcher.get(
                url=url,
                hostname=host,
                ip_address=ip_address,
                extra_headers=extra_headers,
                max_bytes=min(max_bytes, MAX_SURFACE_BODY_BYTES),
                timeout_seconds=min(6.0, remaining),
            )
        except (httpx.HTTPError, OSError, TimeoutError):
            return None

        if ctx.rate_limiter is not None:
            retry_after = _first_header(resp.headers, "retry-after") or None
            ctx.rate_limiter.record_response(resp.status_code, retry_after)
        return resp

    def _inspect_cookies(
        self,
        resp: SurfaceFetchResponse,
        *,
        scheme: Literal["https", "http"],
        asset_url: str,
        seen_cookies: set[str],
        findings: list[UnifiedFinding],
    ) -> None:
        for raw_cookie in _header_values(resp.headers, "set-cookie"):
            parsed = parse_set_cookie_missing_flags(raw_cookie, scheme=scheme)
            if parsed is None:
                continue
            cookie_name, is_auth, missing_flags, present_flags = parsed
            if not missing_flags:
                continue
            dedup_key = cookie_name.lower()
            if dedup_key in seen_cookies:
                continue
            seen_cookies.add(dedup_key)

            severity: Severity = "high" if is_auth else "medium"
            cvss = Decimal("7.1") if is_auth else Decimal("5.3")
            cwe = (
                "CWE-1004"
                if "HttpOnly" in missing_flags
                else ("CWE-614" if "Secure" in missing_flags else "CWE-1275")
            )
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="COOKIE_SECURITY_FLAGS_MISSING",
                    asset_value=asset_url,
                    location=resp.url,
                    title=(
                        f"Session/Auth Cookie '{cookie_name}' Missing Security Flags"
                        if is_auth
                        else f"Cookie '{cookie_name}' Missing Security Flags"
                    ),
                    severity=severity,
                    cvss_score=cvss,
                    cwe_id=cwe,
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "cookie": f"{cookie_name}=<REDACTED>",
                        "is_session_or_auth_cookie": is_auth,
                        "missing_flags": missing_flags,
                        "present_flags": present_flags,
                        "url": resp.url,
                    }),
                    remediation_summary=(
                        f"Set HttpOnly, Secure, and SameSite=Lax (or Strict) attributes on cookie "
                        f"'{cookie_name}' to protect against XSS theft, cleartext interception, "
                        "and CSRF."
                    ),
                )
            )

    def _inspect_csp(
        self,
        resp: SurfaceFetchResponse,
        *,
        asset_url: str,
        seen_csp_digests: set[str],
        findings: list[UnifiedFinding],
    ) -> None:
        csp_values = _header_values(resp.headers, "content-security-policy")
        if not csp_values:
            return
        csp_header = "; ".join(v.strip() for v in csp_values if v.strip())
        if not csp_header:
            return
        digest = hashlib.sha256(csp_header.encode("utf-8")).hexdigest()[:16]
        if digest in seen_csp_digests:
            return

        weaknesses, offending = parse_csp_weaknesses(csp_header)
        if not weaknesses:
            return
        seen_csp_digests.add(digest)

        findings.append(
            UnifiedFinding(
                plugin_id=self.plugin_id,
                check_id="CSP_WEAK_DIRECTIVES",
                asset_value=asset_url,
                location=resp.url,
                title="Content-Security-Policy Contains Unsafe or Incomplete Directives",
                severity="medium",
                cvss_score=Decimal("5.4"),
                cwe_id="CWE-693",
                owasp_category="A05:2021",
                evidence=redact_dict({
                    "url": resp.url,
                    "weaknesses": weaknesses[:8],
                    "offending_directives": offending,
                    "policy_preview": redact_text(csp_header, max_length=400),
                }),
                remediation_summary=(
                    "Eliminate 'unsafe-inline', 'unsafe-eval', wildcards, and http:/data: from "
                    "script-src using cryptographic nonces/hashes, enforce object-src 'none', "
                    "and define frame-ancestors 'none' or 'self'."
                ),
            )
        )

    def _inspect_html_surface(
        self,
        resp: SurfaceFetchResponse,
        *,
        scheme: Literal["https", "http"],
        asset_url: str,
        seen_insecure_locs: set[str],
        seen_comment_findings: set[str],
        findings: list[UnifiedFinding],
    ) -> None:
        html = resp.body.decode("utf-8", errors="replace")

        # 1. Insecure forms & active mixed content (CWE-319)
        insecure_issues: list[dict[str, str]] = []
        if scheme == "https":
            for form_match in _FORM_TAG_RE.finditer(html):
                attrs = form_match.group(1)
                action_match = _FORM_ACTION_ATTR_RE.search(attrs)
                if action_match is not None:
                    action_val = (
                        action_match.group(1)
                        or action_match.group(2)
                        or action_match.group(3)
                        or ""
                    ).strip()
                    if action_val.lower().startswith("http://"):
                        insecure_issues.append(
                            {
                                "type": "insecure_form_action",
                                "target": redact_text(action_val, max_length=200),
                            }
                        )
            for src in _extract_attr_values(_SCRIPT_SRC_RE, html):
                if src.lower().startswith("http://"):
                    insecure_issues.append(
                        {
                            "type": "mixed_content_script",
                            "target": redact_text(src, max_length=200),
                        }
                    )
            for src in _extract_attr_values(_IFRAME_SRC_RE, html):
                if src.lower().startswith("http://"):
                    insecure_issues.append(
                        {
                            "type": "mixed_content_iframe",
                            "target": redact_text(src, max_length=200),
                        }
                    )
        else:
            if _PASSWORD_INPUT_RE.search(html) is not None:
                insecure_issues.append(
                    {
                        "type": "cleartext_password_input",
                        "target": resp.url,
                    }
                )

        norm_loc = normalize_url(resp.url)
        if insecure_issues and norm_loc not in seen_insecure_locs:
            seen_insecure_locs.add(norm_loc)
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="INSECURE_FORM_OR_MIXED_CONTENT",
                    asset_value=asset_url,
                    location=resp.url,
                    title="Insecure Cleartext Form Submission or Active Mixed Content",
                    severity="medium",
                    cvss_score=Decimal("5.9"),
                    cwe_id="CWE-319",
                    owasp_category="A02:2021",
                    evidence=redact_dict({
                        "url": resp.url,
                        "page_scheme": scheme,
                        "issues": insecure_issues[:10],
                    }),
                    remediation_summary=(
                        "Serve all authentication forms over HTTPS, submit forms exclusively to "
                        "https:// targets, and load all scripts and iframes over HTTPS."
                    ),
                )
            )

        # 2. Sensitive HTML comments (CWE-615, INV-06 redacted)
        matched_comments: list[str] = []
        for comment_match in _HTML_COMMENT_RE.finditer(html):
            raw_comment = comment_match.group(1).strip()
            if not raw_comment or len(raw_comment) < 4:
                continue
            redacted_comment = redact_text(raw_comment, max_length=240)
            has_secret_redaction = "[REDACTED" in redacted_comment
            has_keyword = _SENSITIVE_COMMENT_KW_RE.search(raw_comment) is not None
            if has_secret_redaction or has_keyword:
                matched_comments.append(redacted_comment)
                if len(matched_comments) >= 5:
                    break

        comment_key = f"comment:{norm_loc}"
        if matched_comments and comment_key not in seen_comment_findings:
            seen_comment_findings.add(comment_key)
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="SENSITIVE_HTML_COMMENT_OR_SOURCEMAP",
                    asset_value=asset_url,
                    location=resp.url,
                    title="Sensitive Internal Information Exposed in HTML Comments",
                    severity="low",
                    cvss_score=Decimal("3.7"),
                    cwe_id="CWE-615",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "artifact": "html_comment",
                        "url": resp.url,
                        "redacted_comments": matched_comments,
                    }),
                    remediation_summary=(
                        "Strip developer comments, internal endpoints, and credential references "
                        "from production HTML templates during build and deployment."
                    ),
                )
            )

    async def _check_cors_on_route(
        self,
        *,
        route_path: str,
        base_url: str,
        host: str,
        ip_address: str,
        ctx: PluginContext,
        deadline: float,
        findings: list[UnifiedFinding],
    ) -> None:
        target_url = f"{base_url}{route_path}"
        reflected_emitted = False

        for probe_origin in (CORS_PROBE_ORIGIN, "null"):
            resp = await self._fetch(
                url=target_url,
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
                extra_headers={"Origin": probe_origin},
            )
            if resp is None:
                continue

            acao_vals = [
                v.strip().lower()
                for v in _header_values(resp.headers, "access-control-allow-origin")
            ]
            acac_vals = [
                v.strip().lower()
                for v in _header_values(resp.headers, "access-control-allow-credentials")
            ]

            if probe_origin in acao_vals and "true" in acac_vals:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="CORS_MISCONFIG_REFLECTED_CREDENTIALS",
                        asset_value=base_url,
                        location=target_url,
                        title=(
                            "CORS Reflects Untrusted Origin With Credentials Enabled "
                            f"({route_path})"
                        ),
                        severity="high",
                        cvss_score=Decimal("7.5"),
                        cwe_id="CWE-942",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": target_url,
                            "tested_origin": probe_origin,
                            "access_control_allow_origin": probe_origin,
                            "access_control_allow_credentials": "true",
                        }),
                        remediation_summary=(
                            "Validate the Origin header against a strict server-side allowlist "
                            "of trusted origins and never reflect arbitrary origins or 'null' "
                            "when Access-Control-Allow-Credentials: true is enabled."
                        ),
                    )
                )
                reflected_emitted = True
                break

            if (
                probe_origin == CORS_PROBE_ORIGIN
                and _is_api_route(route_path)
                and "*" in acao_vals
                and _is_json_response(resp)
            ):
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="CORS_WILDCARD_API_ENDPOINT",
                        asset_value=base_url,
                        location=target_url,
                        title=f"Wildcard CORS Policy on JSON API Endpoint ({route_path})",
                        severity="medium",
                        cvss_score=Decimal("5.3"),
                        cwe_id="CWE-942",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": target_url,
                            "access_control_allow_origin": "*",
                            "content_type": _content_type_mime(resp.headers),
                            "status_code": resp.status_code,
                        }),
                        remediation_summary=(
                            "Restrict Access-Control-Allow-Origin on JSON API endpoints to "
                            "explicitly authorized frontend origins rather than '*'."
                        ),
                    )
                )
                break

        _ = reflected_emitted

    async def _probe_sourcemaps(
        self,
        *,
        script_paths: list[str],
        base_url: str,
        scheme: Literal["https", "http"],
        host: str,
        port: int,
        ip_address: str,
        baseline: _Soft404Baseline | None,
        ctx: PluginContext,
        deadline: float,
        findings: list[UnifiedFinding],
    ) -> None:
        seen_map_urls: set[str] = set()
        for script_path in script_paths[:MAX_SOURCEMAP_PROBES]:
            script_url = f"{base_url}{script_path}"
            js_resp = await self._fetch(
                url=script_url,
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
            )
            if js_resp is None or js_resp.status_code != 200 or _is_html_response(js_resp):
                continue

            raw_map_ref = _first_header(js_resp.headers, "sourcemap") or _first_header(
                js_resp.headers, "x-sourcemap"
            )
            if not raw_map_ref:
                tail_text = js_resp.body[-4096:].decode("utf-8", errors="replace")
                matches = _SOURCEMAP_DIRECTIVE_RE.findall(tail_text)
                if matches:
                    raw_map_ref = matches[-1].strip()
            if not raw_map_ref or raw_map_ref.lower().startswith("data:"):
                continue

            map_path = _resolve_same_origin_path(
                raw_map_ref,
                current_url=script_url,
                expected_scheme=scheme,
                expected_host=host,
                expected_port=port,
            )
            if map_path is None:
                continue
            map_url = f"{base_url}{map_path}"
            norm_map = normalize_url(map_url)
            if norm_map in seen_map_urls:
                continue
            seen_map_urls.add(norm_map)

            map_resp = await self._fetch(
                url=map_url,
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
                max_bytes=MAX_SOURCEMAP_BYTES,
            )
            if map_resp is None or map_resp.status_code != 200 or _is_soft_404(map_resp, baseline):
                continue

            valid_v3, source_count = _is_valid_sourcemap_v3(map_resp.body)
            if not valid_v3:
                continue

            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="SENSITIVE_HTML_COMMENT_OR_SOURCEMAP",
                    asset_value=base_url,
                    location=map_url,
                    title="Exposed JavaScript Source Map File (.js.map)",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-540",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "artifact": "sourcemap_v3",
                        "script_url": script_url,
                        "sourcemap_url": map_url,
                        "sourcemap_version": 3,
                        "source_file_count": source_count,
                    }),
                    remediation_summary=(
                        "Disable public .js.map deployment in production builds or upload source "
                        "maps privately to your error-tracking service rather than serving them "
                        "publicly."
                    ),
                )
            )

    async def _probe_open_directories(
        self,
        *,
        robots_disallow_paths: list[str],
        base_url: str,
        scheme: Literal["https", "http"],
        host: str,
        port: int,
        ip_address: str,
        baseline: _Soft404Baseline | None,
        ctx: PluginContext,
        deadline: float,
        findings: list[UnifiedFinding],
    ) -> None:
        """Passively detect open directory listings (INV-01/INV-06: zero file downloads)."""
        candidates: list[str] = []
        seen_keys: set[str] = set()
        for raw_path in (*robots_disallow_paths, *_CURATED_DIR_PATHS):
            clean = raw_path.strip()
            if not clean.startswith("/") or clean == "/":
                continue
            key = _canonical_dir_key(clean)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            candidates.append(clean)
            if len(candidates) >= MAX_DIR_PROBES:
                break

        emitted_keys: set[str] = set()
        for dir_path in candidates:
            if time.monotonic() >= deadline - 0.5:
                break
            probe_url = f"{base_url}{dir_path}"
            resp = await self._fetch(
                url=probe_url,
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
            )
            if resp is None:
                continue

            effective_path = dir_path
            effective_url = probe_url

            # Follow at most ONE same-origin trailing-slash redirect (/ftp -> /ftp/)
            if resp.status_code in _REDIRECT_STATUSES:
                loc = _first_header(resp.headers, "location")
                redirected_path = (
                    _is_trailing_slash_same_origin_redirect(
                        location=loc,
                        original_url=probe_url,
                        original_path=dir_path,
                        scheme=scheme,
                        host=host,
                        port=port,
                    )
                    if loc
                    else None
                )
                if redirected_path is None:
                    continue
                effective_path = redirected_path
                effective_url = f"{base_url}{redirected_path}"
                resp = await self._fetch(
                    url=effective_url,
                    host=host,
                    ip_address=ip_address,
                    ctx=ctx,
                    deadline=deadline,
                )
                if resp is None:
                    continue

            if resp.status_code != 200:
                continue
            if baseline is not None and baseline.is_catchall_200:
                if hashlib.sha256(resp.body).hexdigest() == baseline.body_sha256:
                    continue
                if baseline.has_dir_marker:
                    continue

            html = resp.body.decode("utf-8", errors="replace")
            matched = _match_directory_listing_marker(html)
            if matched is None:
                continue

            marker_name, listed_entry_count = matched
            emit_key = _canonical_dir_key(effective_path)
            if emit_key in emitted_keys:
                continue
            emitted_keys.add(emit_key)

            is_sensitive = _is_sensitive_directory_path(effective_path)
            severity: Severity = "high" if is_sensitive else "medium"
            cvss = Decimal("7.5") if is_sensitive else Decimal("5.3")
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="OPEN_DIRECTORY_LISTING_EXPOSED",
                    asset_value=base_url,
                    location=normalize_url(effective_url),
                    title=(
                        f"Sensitive Directory Listing Publicly Exposed ({effective_path})"
                        if is_sensitive
                        else f"Open Web Directory Listing Exposed ({effective_path})"
                    ),
                    severity=severity,
                    cvss_score=cvss,
                    cwe_id="CWE-548",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "path": effective_path,
                        "url": normalize_url(effective_url),
                        "status_code": resp.status_code,
                        "matched_marker": marker_name,
                        "listed_entry_count": listed_entry_count,
                    }),
                    remediation_summary=(
                        "Disable web server directory auto-indexing (Nginx autoindex off, "
                        "Apache Options -Indexes, remove Express serve-index) and restrict "
                        "access to sensitive directories."
                    ),
                )
            )

    async def run(self, ctx: PluginContext) -> PluginResult:
        started_perf = time.perf_counter()
        deadline = time.monotonic() + self._budget_seconds
        host = ctx.hostname.strip().lower().rstrip(".")
        scheme = ctx.scheme
        port = ctx.port
        base_url = _format_base_url(scheme, host, port)

        findings: list[UnifiedFinding] = []
        assets: list[DiscoveredAsset] = []

        ip_address = await self._resolve_ip(host, ctx)
        if ip_address is None:
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=max(0, int((time.perf_counter() - started_perf) * 1000)),
                error=None,
                status="skipped",
            )

        try:
            # 1. Soft-404 baseline fingerprint (SPA catch-all immunity)
            probe_path = f"/__secscan_404_probe_{uuid.uuid4().hex[:12]}"
            baseline_resp = await self._fetch(
                url=f"{base_url}{probe_path}",
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
            )
            baseline = _build_baseline(baseline_resp) if baseline_resp is not None else None

            # 2. Bounded passive same-origin crawl (<= MAX_CRAWL_PAGES)
            queue: deque[str] = deque(["/"])
            queued_set: set[str] = {"/"}
            crawled_paths: list[str] = []
            discovered_scripts: list[str] = []
            discovered_scripts_set: set[str] = set()
            discovered_api_paths: list[str] = []
            discovered_api_set: set[str] = set()

            def _enqueue(raw_ref: str, *, current_url: str) -> None:
                path = _resolve_same_origin_path(
                    raw_ref,
                    current_url=current_url,
                    expected_scheme=scheme,
                    expected_host=host,
                    expected_port=port,
                )
                if path is None:
                    return
                if _is_api_route(path) and path not in discovered_api_set:
                    discovered_api_set.add(path)
                    discovered_api_paths.append(path)
                if _is_crawlable_page_path(path) and path not in queued_set:
                    queued_set.add(path)
                    queue.append(path)

            # Seed routes from /robots.txt and /sitemap.xml
            robots_disallow_paths: list[str] = []
            robots_resp = await self._fetch(
                url=f"{base_url}/robots.txt",
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
                max_bytes=65_536,
            )
            if (
                robots_resp is not None
                and robots_resp.status_code == 200
                and not _is_html_response(robots_resp)
            ):
                robots_text = robots_resp.body.decode("utf-8", errors="replace")
                for match in _ROBOTS_PATH_RE.finditer(robots_text):
                    candidate = match.group(1).strip()
                    if candidate.startswith("/"):
                        _enqueue(candidate, current_url=f"{base_url}/robots.txt")
                for dis_match in _ROBOTS_DISALLOW_RE.finditer(robots_text):
                    raw_dis = dis_match.group(1).strip()
                    if (
                        raw_dis.startswith("/")
                        and raw_dis != "/"
                        and "*" not in raw_dis
                        and "$" not in raw_dis
                        and "?" not in raw_dis
                    ):
                        robots_disallow_paths.append(raw_dis)

            sitemap_resp = await self._fetch(
                url=f"{base_url}/sitemap.xml",
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                deadline=deadline,
                max_bytes=131_072,
            )
            if sitemap_resp is not None and sitemap_resp.status_code == 200:
                sitemap_text = sitemap_resp.body.decode("utf-8", errors="replace")
                for match in _SITEMAP_LOC_RE.finditer(sitemap_text):
                    _enqueue(match.group(1), current_url=f"{base_url}/sitemap.xml")

            seen_cookies: set[str] = set()
            seen_csp_digests: set[str] = set()
            seen_insecure_locs: set[str] = set()
            seen_comment_findings: set[str] = set()

            while queue and len(crawled_paths) < self._max_crawl_pages:
                if time.monotonic() >= deadline - 0.5:
                    break
                path = queue.popleft()
                crawled_paths.append(path)
                page_url = f"{base_url}{path}"
                resp = await self._fetch(
                    url=page_url,
                    host=host,
                    ip_address=ip_address,
                    ctx=ctx,
                    deadline=deadline,
                )
                if resp is None:
                    continue

                self._inspect_cookies(
                    resp,
                    scheme=scheme,
                    asset_url=base_url,
                    seen_cookies=seen_cookies,
                    findings=findings,
                )
                self._inspect_csp(
                    resp,
                    asset_url=base_url,
                    seen_csp_digests=seen_csp_digests,
                    findings=findings,
                )

                if resp.status_code == 200 and _is_html_response(resp):
                    html = resp.body.decode("utf-8", errors="replace")
                    # INV-06 / Passive safety: NEVER crawl or download file links inside
                    # an open directory listing (Apache/Nginx/Python/Express serve-index).
                    if _match_directory_listing_marker(html) is None:
                        self._inspect_html_surface(
                            resp,
                            scheme=scheme,
                            asset_url=base_url,
                            seen_insecure_locs=seen_insecure_locs,
                            seen_comment_findings=seen_comment_findings,
                            findings=findings,
                        )
                        for ref in _extract_attr_values(_A_HREF_RE, html):
                            _enqueue(ref, current_url=page_url)
                        for form_m in _FORM_TAG_RE.finditer(html):
                            act_m = _FORM_ACTION_ATTR_RE.search(form_m.group(1))
                            if act_m is not None:
                                act = act_m.group(1) or act_m.group(2) or act_m.group(3) or ""
                                _enqueue(act, current_url=page_url)
                        for ref in _extract_attr_values(_LINK_HREF_RE, html):
                            _enqueue(ref, current_url=page_url)
                        for script_ref in _extract_attr_values(_SCRIPT_SRC_RE, html):
                            script_path = _resolve_same_origin_path(
                                script_ref,
                                current_url=page_url,
                                expected_scheme=scheme,
                                expected_host=host,
                                expected_port=port,
                            )
                            if (
                                script_path is not None
                                and script_path not in discovered_scripts_set
                            ):
                                discovered_scripts_set.add(script_path)
                                discovered_scripts.append(script_path)

            # 3. API Docs / GraphQL exposure check (soft-404 immune, canonical URL deduped)
            seen_docs_norm: set[str] = set()
            for docs_path in _API_DOCS_PROBE_PATHS:
                if time.monotonic() >= deadline - 0.5:
                    break
                docs_url = f"{base_url}{docs_path}"
                norm_docs = normalize_url(docs_url)
                if norm_docs in seen_docs_norm:
                    continue
                docs_resp = await self._fetch(
                    url=docs_url,
                    host=host,
                    ip_address=ip_address,
                    ctx=ctx,
                    deadline=deadline,
                )
                if docs_resp is None:
                    continue
                detected = _detect_api_docs_or_graphql(docs_resp, baseline)
                if detected is None:
                    continue
                kind, extra_ev = detected
                seen_docs_norm.add(norm_docs)
                assets.append(
                    DiscoveredAsset(
                        asset_type="api_endpoint",
                        value=norm_docs,
                        ip_addresses=(ip_address,),
                        ports=(port,),
                        http_status=docs_resp.status_code,
                    )
                )
                title = (
                    f"Publicly Exposed GraphQL Endpoint or IDE ({docs_path})"
                    if "graphql" in kind
                    else f"Publicly Exposed Interactive API Documentation ({docs_path})"
                )
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="API_DOCS_OR_GRAPHQL_EXPOSED",
                        asset_value=base_url,
                        location=norm_docs,
                        title=title,
                        severity="medium",
                        cvss_score=Decimal("5.3"),
                        cwe_id="CWE-200",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": norm_docs,
                            "path": docs_path,
                            "status_code": docs_resp.status_code,
                            **extra_ev,
                        }),
                        remediation_summary=(
                            "Restrict Swagger UI, OpenAPI specifications, and GraphQL "
                            "introspection/IDEs to authenticated internal networks or disable "
                            "them in production environments."
                        ),
                    )
                )

            # 4. CORS misconfiguration checks on / and up to 4 discovered API routes
            cors_targets = ["/", *discovered_api_paths[:MAX_CORS_API_PROBES]]
            for route_path in cors_targets:
                if time.monotonic() >= deadline - 0.5:
                    break
                await self._check_cors_on_route(
                    route_path=route_path,
                    base_url=base_url,
                    host=host,
                    ip_address=ip_address,
                    ctx=ctx,
                    deadline=deadline,
                    findings=findings,
                )

            # 5. Same-origin JavaScript source-map exposure check (up to 5 scripts)
            if discovered_scripts and time.monotonic() < deadline - 0.5:
                await self._probe_sourcemaps(
                    script_paths=discovered_scripts,
                    base_url=base_url,
                    scheme=scheme,
                    host=host,
                    port=port,
                    ip_address=ip_address,
                    baseline=baseline,
                    ctx=ctx,
                    deadline=deadline,
                    findings=findings,
                )

            # 6. Passive open directory listing check (robots.txt Disallow + curated paths)
            if time.monotonic() < deadline - 0.5:
                await self._probe_open_directories(
                    robots_disallow_paths=robots_disallow_paths,
                    base_url=base_url,
                    scheme=scheme,
                    host=host,
                    port=port,
                    ip_address=ip_address,
                    baseline=baseline,
                    ctx=ctx,
                    deadline=deadline,
                    findings=findings,
                )

        except WafThrottlingAbortError as exc:
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=tuple(assets),
                findings=tuple(findings),
                duration_ms=max(0, int((time.perf_counter() - started_perf) * 1000)),
                error=redact_text(str(exc), max_length=300),
                status="throttled_aborted",
            )

        return PluginResult(
            plugin_id=self.plugin_id,
            assets=tuple(assets),
            findings=tuple(findings),
            duration_ms=max(0, int((time.perf_counter() - started_perf) * 1000)),
            error=None,
            status="ok",
        )
