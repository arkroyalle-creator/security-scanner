"""Build #30 worker unit tests for WebAppSurfacePlugin & localized en/ckb/ar templates."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from urllib.parse import urlsplit

import pytest

from scanner_worker.ai.base import AITriageInput, ReportLanguage
from scanner_worker.ai.templates import (
    _LOCALIZED_BUSINESS_RISK,
    _LOCALIZED_CHECK_TITLES,
    _TEMPLATES,
    build_deterministic_fallback,
)
from scanner_worker.contracts import PluginContext
from scanner_worker.plugins.web_app_surface_plugin import (
    MAX_CRAWL_PAGES,
    MAX_SURFACE_BODY_BYTES,
    SurfaceFetchResponse,
    WebAppSurfacePlugin,
    parse_csp_weaknesses,
)

_NEW_CHECK_IDS: tuple[str, ...] = (
    "CORS_MISCONFIG_REFLECTED_CREDENTIALS",
    "CORS_WILDCARD_API_ENDPOINT",
    "COOKIE_SECURITY_FLAGS_MISSING",
    "CSP_WEAK_DIRECTIVES",
    "API_DOCS_OR_GRAPHQL_EXPOSED",
    "INSECURE_FORM_OR_MIXED_CONTENT",
    "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP",
    "OPEN_DIRECTORY_LISTING_EXPOSED",
)


class _MockSurfaceFetcher:
    """Deterministic in-memory SurfaceFetcherProtocol recording every request."""

    def __init__(
        self,
        routes: dict[str, tuple[int, list[tuple[str, str]], bytes]],
        *,
        catchall: tuple[int, list[tuple[str, str]], bytes] | None = None,
        reflect_origin_paths: set[str] | None = None,
    ) -> None:
        self._routes = routes
        self._catchall = catchall or (404, [("Content-Type", "text/plain")], b"Not Found")
        self._reflect_origin_paths = reflect_origin_paths or set()
        self.calls: list[tuple[str, str, int, dict[str, str]]] = []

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
        _ = (ip_address, timeout_seconds)
        hdrs_in = dict(extra_headers or {})
        self.calls.append((url, hostname, max_bytes, hdrs_in))
        path = urlsplit(url).path or "/"
        status_code, base_headers, raw_body = self._routes.get(path, self._catchall)
        headers = list(base_headers)

        origin = hdrs_in.get("Origin")
        if origin and path in self._reflect_origin_paths:
            headers.append(("Access-Control-Allow-Origin", origin))
            headers.append(("Access-Control-Allow-Credentials", "true"))

        capped = raw_body[:max_bytes]
        return SurfaceFetchResponse(
            status_code=status_code,
            headers=tuple(headers),
            body=capped,
            truncated=len(raw_body) > max_bytes,
            url=url,
        )


def _make_ctx(
    *,
    hostname: str = "app.example.com",
    scheme: str = "https",
    port: int = 443,
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="https" if scheme == "https" else "http",
        port=port,
    )


async def test_web_app_surface_detects_all_six_check_families() -> None:
    # Construct synthetic secret via concatenation (Push Protection clean)
    synthetic_gh = "gh" + "p_" + ("a" * 36)
    session_cookie_val = "s%3A" + "demoSessionVal987654321"

    index_html = (
        "<!doctype html><html><head><title>App</title></head><body>"
        f"<!-- TODO: staging admin token {synthetic_gh} at /api/v1/users -->"
        '<a href="/api/v1/users">Users API</a>'
        '<a href="https://evil-external.example.net/escape">External</a>'
        '<form action="http://app.example.com/submit"><input type="text"></form>'
        '<script src="http://cdn.insecure.example/legacy.js"></script>'
        '<script src="/static/bundle.js"></script>'
        "</body></html>"
    ).encode()

    openapi_json = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Test API", "version": "1.0"},
            "paths": {"/api/v1/users": {"get": {}}},
        }
    ).encode()

    swagger_html = (
        b"<!doctype html><html><body>"
        b"<div id='swagger-ui'>SwaggerUIBundle</div>"
        b"</body></html>"
    )

    bundle_js = b"console.log('app');\n//# sourceMappingURL=bundle.js.map\n"
    bundle_map = json.dumps(
        {
            "version": 3,
            "file": "bundle.js",
            "sources": ["src/index.ts", "src/auth.ts"],
            "mappings": "AAAA",
        }
    ).encode()

    fetcher = _MockSurfaceFetcher(
        routes={
            "/": (
                200,
                [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Set-Cookie", f"connect.sid={session_cookie_val}; Path=/"),
                    ("Set-Cookie", "theme=dark; Path=/"),
                    (
                        "Content-Security-Policy",
                        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
                    ),
                ],
                index_html,
            ),
            "/api/v1/users": (
                200,
                [
                    ("Content-Type", "application/json"),
                    ("Access-Control-Allow-Origin", "*"),
                ],
                b'{"users": []}',
            ),
            "/api-docs": (
                200,
                [("Content-Type", "text/html; charset=utf-8")],
                swagger_html,
            ),
            "/openapi.json": (
                200,
                [("Content-Type", "application/json")],
                openapi_json,
            ),
            "/static/bundle.js": (
                200,
                [("Content-Type", "application/javascript")],
                bundle_js,
            ),
            "/static/bundle.js.map": (
                200,
                [("Content-Type", "application/json")],
                bundle_map,
            ),
        },
        reflect_origin_paths={"/"},
    )

    plugin = WebAppSurfacePlugin(fetcher=fetcher)
    res = await plugin.run(_make_ctx())
    assert res.status == "ok"

    by_check: dict[str, list[object]] = {}
    for f in res.findings:
        by_check.setdefault(f.check_id, []).append(f)

    # 1. Reflected Origin CORS + credentials -> high
    assert "CORS_MISCONFIG_REFLECTED_CREDENTIALS" in by_check
    cors_hi = [f for f in res.findings if f.check_id == "CORS_MISCONFIG_REFLECTED_CREDENTIALS"]
    assert cors_hi[0].severity == "high"
    assert cors_hi[0].cwe_id == "CWE-942"

    # 2. Wildcard JSON API CORS -> medium
    assert "CORS_WILDCARD_API_ENDPOINT" in by_check
    cors_wc = [f for f in res.findings if f.check_id == "CORS_WILDCARD_API_ENDPOINT"]
    assert cors_wc[0].severity == "medium"

    # 3. Cookies: connect.sid -> high, theme -> medium, raw cookie value strictly redacted (INV-06)
    cookie_findings = [f for f in res.findings if f.check_id == "COOKIE_SECURITY_FLAGS_MISSING"]
    assert len(cookie_findings) == 2
    by_cookie_name = {str(f.evidence["cookie"]): f for f in cookie_findings}
    assert "connect.sid=<REDACTED>" in by_cookie_name
    assert by_cookie_name["connect.sid=<REDACTED>"].severity == "high"
    assert "theme=<REDACTED>" in by_cookie_name
    assert by_cookie_name["theme=<REDACTED>"].severity == "medium"
    for f in res.findings:
        assert session_cookie_val not in json.dumps(f.evidence)

    # 4. Weak CSP directives -> medium
    csp_findings = [f for f in res.findings if f.check_id == "CSP_WEAK_DIRECTIVES"]
    assert len(csp_findings) == 1
    assert csp_findings[0].severity == "medium"
    assert "'unsafe-inline'" in str(csp_findings[0].evidence["offending_directives"])
    assert "'unsafe-eval'" in str(csp_findings[0].evidence["offending_directives"])

    # 5. API Docs / OpenAPI exposed -> medium
    docs_findings = [f for f in res.findings if f.check_id == "API_DOCS_OR_GRAPHQL_EXPOSED"]
    assert len(docs_findings) >= 2
    assert all(f.severity == "medium" for f in docs_findings)

    # 6. Mixed content / insecure form -> medium
    mixed = [f for f in res.findings if f.check_id == "INSECURE_FORM_OR_MIXED_CONTENT"]
    assert len(mixed) == 1
    assert mixed[0].severity == "medium"

    # 7. Sensitive HTML comment (redacted!) + live SourceMap v3
    comment_or_map = [
        f for f in res.findings if f.check_id == "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP"
    ]
    assert len(comment_or_map) == 2
    artifacts = {str(f.evidence["artifact"]): f for f in comment_or_map}
    assert "html_comment" in artifacts
    assert artifacts["html_comment"].severity == "low"
    assert synthetic_gh not in json.dumps(artifacts["html_comment"].evidence)
    assert "[REDACTED_GITHUB_TOKEN]" in json.dumps(artifacts["html_comment"].evidence)
    assert "sourcemap_v3" in artifacts
    assert artifacts["sourcemap_v3"].severity == "medium"

    # External link was NEVER fetched
    fetched_hosts = {urlsplit(call[0]).hostname for call in fetcher.calls}
    assert "evil-external.example.net" not in fetched_hosts
    assert "cdn.insecure.example" not in fetched_hosts


async def test_spa_soft_404_catchall_produces_zero_docs_or_sourcemap_false_positives() -> None:
    """An SPA returning 200 OK index.html for every path MUST NOT trigger false positives."""
    spa_shell = (
        b"<!doctype html><html><head><title>SPA App</title></head>"
        b"<body><div id='root'></div><script src='/app.js'></script></body></html>"
    )
    strict_csp = (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'"
    )
    fetcher = _MockSurfaceFetcher(
        routes={
            "/app.js": (
                200,
                [("Content-Type", "application/javascript")],
                b"console.log('clean');\n//# sourceMappingURL=app.js.map\n",
            ),
        },
        catchall=(
            200,
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", strict_csp),
            ],
            spa_shell,
        ),
    )

    plugin = WebAppSurfacePlugin(fetcher=fetcher)
    res = await plugin.run(_make_ctx())
    assert res.status == "ok"
    check_ids = {f.check_id for f in res.findings}
    assert "API_DOCS_OR_GRAPHQL_EXPOSED" not in check_ids
    assert "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP" not in check_ids
    assert "CSP_WEAK_DIRECTIVES" not in check_ids
    assert "OPEN_DIRECTORY_LISTING_EXPOSED" not in check_ids


async def test_cleartext_http_password_form_triggers_insecure_form_finding() -> None:
    login_html = (
        b'<!doctype html><html><body><form action="/login" method="post">'
        b'<input name="email" type="email"><input name="pw" type="password">'
        b"</form></body></html>"
    )
    fetcher = _MockSurfaceFetcher(
        routes={
            "/": (200, [("Content-Type", "text/html")], login_html),
        }
    )
    plugin = WebAppSurfacePlugin(fetcher=fetcher)
    res = await plugin.run(_make_ctx(scheme="http", port=80))
    mixed = [f for f in res.findings if f.check_id == "INSECURE_FORM_OR_MIXED_CONTENT"]
    assert len(mixed) == 1
    assert mixed[0].severity == "medium"
    assert mixed[0].cwe_id == "CWE-319"


async def test_bounded_crawl_enforces_max_pages_same_origin_and_512kib_body_cap() -> None:
    links = "".join(f'<a href="/page-{i}">Page {i}</a>' for i in range(1, 40))
    root_html = (
        f"<!doctype html><html><body>{links}"
        '<a href="https://offsite.example.org/secret">Offsite</a>'
        "</body></html>"
    ).encode()
    routes: dict[str, tuple[int, list[tuple[str, str]], bytes]] = {
        "/": (200, [("Content-Type", "text/html")], root_html),
    }
    for i in range(1, 40):
        routes[f"/page-{i}"] = (
            200,
            [("Content-Type", "text/html")],
            b"<html><body>ok</body></html>",
        )

    fetcher = _MockSurfaceFetcher(routes=routes)
    plugin = WebAppSurfacePlugin(fetcher=fetcher)
    res = await plugin.run(_make_ctx())
    assert res.status == "ok"

    crawled_page_paths = {
        urlsplit(call[0]).path
        for call in fetcher.calls
        if urlsplit(call[0]).path == "/" or urlsplit(call[0]).path.startswith("/page-")
    }
    # Distinct crawled pages MUST stay <= MAX_CRAWL_PAGES (15)
    assert len(crawled_page_paths) <= MAX_CRAWL_PAGES
    # Every call MUST request <= 512 KiB max_bytes (INV-10)
    assert all(call[2] <= MAX_SURFACE_BODY_BYTES for call in fetcher.calls)
    # Zero external host fetches
    assert all(urlsplit(call[0]).hostname == "app.example.com" for call in fetcher.calls)


def test_strict_csp_yields_zero_weaknesses() -> None:
    weaknesses, offending = parse_csp_weaknesses(
        "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    assert weaknesses == []
    assert offending == {}


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_all_8_web_app_surface_check_ids_have_en_ckb_ar_templates(lang: ReportLanguage) -> None:
    for check_id in _NEW_CHECK_IDS:
        key = ("web_app_surface", check_id)
        assert key in _TEMPLATES
        if lang in ("ckb", "ar"):
            assert key in _LOCALIZED_CHECK_TITLES
            assert lang in _LOCALIZED_CHECK_TITLES[key]
            assert key in _LOCALIZED_BUSINESS_RISK
            assert lang in _LOCALIZED_BUSINESS_RISK[key]

        fallback = build_deterministic_fallback(
            AITriageInput(
                plugin_id="web_app_surface",
                check_id=check_id,
                title=check_id,
                severity="medium",
                asset_value="https://app.example.com",
                location="https://app.example.com/",
                report_language=lang,
            )
        )
        assert len(fallback.executive_summary) >= 30
        assert len(fallback.business_risk) >= 20
        assert len(fallback.remediation_steps) >= 1


async def test_open_directory_listing_apache_express_robots_and_no_file_downloads() -> None:
    robots_body = b"User-agent: *\nDisallow: /encryptionkeys\nDisallow: /ftp\n"
    serve_index_ftp = (
        b"<!doctype html><html><head><title>listing directory /ftp</title></head>"
        b'<body><ul id="files" class="view-tiles">'
        b'<li><a href="/ftp/acquisitions.md">acquisitions.md</a></li>'
        b'<li><a href="/ftp/coupons_2013.md.bak">coupons_2013.md.bak</a></li>'
        b"</ul></body></html>"
    )
    serve_index_keys = (
        b"<!doctype html><html><head><title>listing directory /encryptionkeys</title></head>"
        b'<body><ul id="files"><li><a href="/encryptionkeys/jwt.pub">jwt.pub</a></li></ul>'
        b"</body></html>"
    )
    apache_static = (
        b"<!doctype html><html><head><title>Index of /static/</title></head>"
        b"<body><h1>Index of /static/</h1>"
        b'<a href="logo.png">logo.png</a><a href="bundle.js">bundle.js</a>'
        b"</body></html>"
    )

    fetcher = _MockSurfaceFetcher(
        routes={
            "/": (200, [("Content-Type", "text/html")], b"<html><body>Home</body></html>"),
            "/robots.txt": (200, [("Content-Type", "text/plain")], robots_body),
            "/ftp": (301, [("Location", "/ftp/")], b""),
            "/ftp/": (200, [("Content-Type", "text/html")], serve_index_ftp),
            "/encryptionkeys": (200, [("Content-Type", "text/html")], serve_index_keys),
            "/static/": (200, [("Content-Type", "text/html")], apache_static),
        }
    )

    plugin = WebAppSurfacePlugin(fetcher=fetcher)
    res = await plugin.run(_make_ctx())
    assert res.status == "ok"

    dir_findings = [f for f in res.findings if f.check_id == "OPEN_DIRECTORY_LISTING_EXPOSED"]
    assert len(dir_findings) == 3

    by_path = {str(f.evidence["path"]).rstrip("/"): f for f in dir_findings}
    assert by_path["/ftp"].severity == "high"
    assert by_path["/ftp"].cwe_id == "CWE-548"
    assert by_path["/ftp"].evidence["listed_entry_count"] == 2
    assert by_path["/encryptionkeys"].severity == "high"
    assert by_path["/encryptionkeys"].evidence["listed_entry_count"] == 1
    assert by_path["/static"].severity == "medium"
    assert by_path["/static"].evidence["matched_marker"] == "index_of_autoindex"
    assert by_path["/static"].evidence["listed_entry_count"] == 2

    # INV-06/Passive guarantee: listed files inside /ftp and /encryptionkeys were NEVER fetched!
    fetched_paths = {urlsplit(call[0]).path for call in fetcher.calls}
    assert "/ftp/acquisitions.md" not in fetched_paths
    assert "/ftp/coupons_2013.md.bak" not in fetched_paths
    assert "/encryptionkeys/jwt.pub" not in fetched_paths


async def test_open_directory_listing_not_suppressed_by_similar_size_spa_catchall() -> None:
    """Real directory listings matching SPA soft-404 byte length must still be detected."""
    serve_index_ftp = (
        b"<!doctype html><html><head><title>listing directory /ftp</title></head>"
        b'<body><ul id="files" class="view-tiles">'
        b'<li><a href="/ftp/acquisitions.md">acquisitions.md</a></li>'
        b"</ul>" + b"<!-- pad -->" * 40 + b"</body></html>"
    )
    # Build a 200 OK SPA catch-all shell with nearly identical byte length to /ftp
    spa_shell = (
        b"<!doctype html><html><head><title>Example SPA</title></head>"
        b"<body><app-root></app-root>"
        + b" " * max(0, len(serve_index_ftp) - 105)
        + b"</body></html>"
    )
    robots_txt = b"User-agent: *\nDisallow: /ftp\n"
    fetcher = _MockSurfaceFetcher(
        routes={
            "/": (200, [("Content-Type", "text/html")], spa_shell),
            "/robots.txt": (200, [("Content-Type", "text/plain")], robots_txt),
            "/ftp": (200, [("Content-Type", "text/html")], serve_index_ftp),
        },
        catchall=(200, [("Content-Type", "text/html")], spa_shell),
    )

    res = await WebAppSurfacePlugin(fetcher=fetcher).run(_make_ctx())
    assert res.status == "ok"
    dir_findings = [f for f in res.findings if f.check_id == "OPEN_DIRECTORY_LISTING_EXPOSED"]
    assert len(dir_findings) == 1
    assert dir_findings[0].evidence["path"] == "/ftp"
    assert dir_findings[0].severity == "high"
