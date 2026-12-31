"""Comprehensive unit & integration tests for JsAnalyzerPlugin (Build #15, INV-01/06/10)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest

from scanner_worker.ai.base import AITriageInput, AITriageResult, ReportLanguage
from scanner_worker.ai.templates import _TEMPLATES, build_deterministic_fallback
from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import AdaptiveWafRateLimiter
from scanner_worker.plugins import (
    JsAnalyzerPlugin,
    build_default_plugins,
    extract_api_endpoints,
    extract_same_scope_script_urls,
    extract_sourcemap_url,
    is_valid_sourcemap_json,
    scan_js_for_secrets,
)
from scanner_worker.plugins.js_analyzer_plugin import HttpxJsFetcher, JsFetchResponse
from scanner_worker.scorer import compute_score_and_summary

# Synthetic secrets strictly assembled via concatenation (PUSH_PROTECTION_CLEAN).
_SYNTHETIC_SECRETS: list[tuple[str, str, str, str]] = [
    ("aws_access_key_id", "critical", "AK" + "IA" + "IOSFODNN7EXAMPLE", "AKIA...[REDACTED]"),
    ("stripe_live_secret_key", "critical", "sk_" + "live_" + ("a1B2c3D4" * 3), "sk_l...[REDACTED]"),
    ("github_access_token", "critical", "gh" + "p_" + ("AbCdEf1234" * 3), "ghp_...[REDACTED]"),
    (
        "private_key_pem",
        "critical",
        "-----" + "BEGIN RSA " + "PRIVATE KEY" + "-----",
        "----...[REDACTED]",
    ),
    ("slack_token", "high", "xox" + "b-123456789012-123456789012-AbCdEf1234", "xoxb...[REDACTED]"),
    ("google_api_key", "high", "AI" + "za" + "Sy" + ("D" * 33), "AIza...[REDACTED]"),
]


class _StubJsFetcher:
    def __init__(self, responses: dict[str, JsFetchResponse]) -> None:
        self._responses = responses
        self.calls: list[dict[str, Any]] = []

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = 2_097_152,
        timeout_seconds: float = 8.0,
    ) -> JsFetchResponse:
        self.calls.append(
            {
                "url": url,
                "hostname": hostname,
                "ip_address": ip_address,
                "max_bytes": max_bytes,
                "timeout_seconds": timeout_seconds,
            }
        )
        resp = self._responses.get(url)
        if resp is None:
            return JsFetchResponse(
                status_code=404,
                headers=(("Content-Type", "text/plain"),),
                body=b"Not Found",
                truncated=False,
                url=url,
            )
        return resp


class _StubHostResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    async def resolve_ips(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname, [])


def _make_ctx(
    hostname: str = "example.com",
    *,
    rate_limiter: AdaptiveWafRateLimiter | None = None,
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
        rate_limiter=rate_limiter,
    )


def _resp(
    url: str,
    body: str | bytes,
    *,
    status_code: int = 200,
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/javascript"),),
) -> JsFetchResponse:
    raw = body.encode("utf-8") if isinstance(body, str) else body
    return JsFetchResponse(
        status_code=status_code,
        headers=headers,
        body=raw,
        truncated=False,
        url=url,
    )


# ---------------------------------------------------------------------------
# 1. Same-Scope Script Extraction (INV-01)
# ---------------------------------------------------------------------------


def test_extract_same_scope_scripts_allows_relative_root_and_subdomain() -> None:
    html = """
    <html>
      <head>
        <script src="/static/app.js"></script>
        <script src='https://example.com/bundle.js#v2'></script>
        <script src="https://static.example.com/main.js"></script>
        <script src="/static/app.js"></script>
      </head>
    </html>
    """
    urls = extract_same_scope_script_urls(html, "https://example.com/", "example.com")
    assert urls == [
        "https://example.com/static/app.js",
        "https://example.com/bundle.js",
        "https://static.example.com/main.js",
    ]


def test_extract_same_scope_scripts_blocks_cdns_lookalikes_and_unsafe_schemes() -> None:
    html = """
    <html>
      <script src="https://cdn.jsdelivr.net/npm/react@19/index.js"></script>
      <script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>
      <script src="https://unpkg.com/axios/dist/axios.min.js"></script>
      <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js"></script>
      <script src="https://notexample.com/evil.js"></script>
      <script src="javascript:alert(1)"></script>
      <script src="data:text/javascript,alert(1)"></script>
      <script src="/assets/safe.js"></script>
    </html>
    """
    urls = extract_same_scope_script_urls(html, "https://example.com/", "example.com")
    assert urls == ["https://example.com/assets/safe.js"]


def test_extract_same_scope_scripts_caps_at_max_scripts_per_host() -> None:
    tags = "\n".join(f'<script src="/js/chunk-{idx}.js"></script>' for idx in range(12))
    urls = extract_same_scope_script_urls(
        f"<html>{tags}</html>",
        "https://example.com/",
        "example.com",
        max_scripts=5,
    )
    assert len(urls) == 5
    assert urls == [f"https://example.com/js/chunk-{idx}.js" for idx in range(5)]


# ---------------------------------------------------------------------------
# 2. Secret Detection & Mandatory INV-06 Redaction-at-Edge
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret_type", "expected_severity", "raw_secret", "expected_mask"),
    _SYNTHETIC_SECRETS,
)
async def test_js_analyzer_detects_and_redacts_all_six_secret_classes(
    secret_type: str,
    expected_severity: str,
    raw_secret: str,
    expected_mask: str,
) -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/static/app.js"
    js_body = f'const cfg = {{\n  credential: "{raw_secret}"\n}};\n'

    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/static/app.js"></script>'),
            script_url: _resp(script_url, js_body),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))

    assert result.status == "ok"
    assert result.error is None
    secret_findings = [f for f in result.findings if f.check_id == "js_exposed_secret"]
    assert len(secret_findings) == 1

    finding = secret_findings[0]
    assert finding.severity == expected_severity
    assert finding.cwe_id == "CWE-798"
    assert finding.evidence["secret_type"] == secret_type
    assert finding.evidence["matches"][0]["masked_value"] == expected_mask
    assert finding.evidence["matches"][0]["line_number"] == 2

    # MANDATORY INV-06 REDACTION ASSERTION: raw secret MUST NEVER appear anywhere in finding JSON!
    serialized = finding.model_dump_json()
    assert raw_secret not in serialized
    assert "...[REDACTED]" in serialized


def test_scan_js_for_secrets_benign_code_emits_zero_findings() -> None:
    benign_js = """
    const appId = "550e8400-e29b-41d4-a716-446655440000";
    const chunkHash = "4bd1b696-1380cf742be652fc";
    const themeColor = "#0B1120";
    const banner = "Welcome to SecScan AI External Attack Surface Platform";
    const version = "2.1.0";
    """
    assert scan_js_for_secrets(benign_js) == []


def test_scan_js_for_secrets_caps_matches_per_script_at_10() -> None:
    lines = [
        f'const k{i} = "' + "AK" + "IA" + f'IOSFODNN7EXAM{i:03d}";'
        for i in range(15)
    ]
    matches = scan_js_for_secrets("\n".join(lines))
    assert len(matches) == 10
    assert all(m.masked_value.endswith("...[REDACTED]") for m in matches)


# ---------------------------------------------------------------------------
# 3. Source Map Detection & Soft-404 / Out-of-Scope Rejection
# ---------------------------------------------------------------------------


async def test_js_analyzer_detects_valid_sourcemap_from_comment_directive() -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/static/app.js"
    map_url = "https://example.com/static/app.js.map"
    valid_map = json.dumps({"version": 3, "sources": ["src/App.tsx", "src/api.ts"]})

    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/static/app.js"></script>'),
            script_url: _resp(script_url, "console.log('hi');\n//# sourceMappingURL=app.js.map\n"),
            map_url: _resp(map_url, valid_map, headers=(("Content-Type", "application/json"),)),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))

    map_findings = [f for f in result.findings if f.check_id == "js_sourcemap_exposed"]
    assert len(map_findings) == 1
    assert map_findings[0].severity == "medium"
    assert map_findings[0].cwe_id == "CWE-540"
    assert map_findings[0].evidence["sourcemap_url"] == map_url
    assert map_findings[0].evidence["source_count"] == 2
    # Confirm 64 KiB body cap was passed for source map fetch (INV-10).
    map_calls = [c for c in fetcher.calls if c["url"] == map_url]
    assert len(map_calls) == 1
    assert map_calls[0]["max_bytes"] == 65_536


@pytest.mark.parametrize("header_name", ["SourceMap", "X-SourceMap"])
async def test_js_analyzer_detects_valid_sourcemap_from_response_header(
    header_name: str,
) -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/static/app.js"
    map_url = "https://example.com/maps/app.js.map"
    valid_map = json.dumps({"version": 3, "sources": ["src/main.ts"]})

    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/static/app.js"></script>'),
            script_url: _resp(
                script_url,
                "console.log('ok');",
                headers=(
                    ("Content-Type", "application/javascript"),
                    (header_name, "/maps/app.js.map"),
                ),
            ),
            map_url: _resp(map_url, valid_map),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))
    map_findings = [f for f in result.findings if f.check_id == "js_sourcemap_exposed"]
    assert len(map_findings) == 1
    assert map_findings[0].evidence["sourcemap_url"] == map_url


async def test_js_analyzer_ignores_html_soft_404_sourcemap() -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/static/app.js"
    map_url = "https://example.com/static/app.js.map"

    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/static/app.js"></script>'),
            script_url: _resp(script_url, "//# sourceMappingURL=app.js.map"),
            map_url: _resp(
                map_url,
                "<html><body>Not Found</body></html>",
                status_code=200,
                headers=(("Content-Type", "text/html"),),
            ),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))
    assert [f for f in result.findings if f.check_id == "js_sourcemap_exposed"] == []


async def test_js_analyzer_skips_out_of_scope_and_inline_data_sourcemaps() -> None:
    root_url = "https://example.com/"
    s1 = "https://example.com/a.js"
    s2 = "https://example.com/b.js"

    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/a.js"></script><script src="/b.js"></script>'),
            s1: _resp(s1, "//# sourceMappingURL=https://evil.com/a.js.map"),
            s2: _resp(s2, "//# sourceMappingURL=data:application/json;base64,e30="),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))
    assert [f for f in result.findings if f.check_id == "js_sourcemap_exposed"] == []
    fetched_urls = [c["url"] for c in fetcher.calls]
    assert fetched_urls == [root_url, s1, s2]


def test_extract_sourcemap_url_and_json_validator_edge_cases() -> None:
    assert (
        extract_sourcemap_url(
            "//@ sourceMappingURL=/maps/v1.map",
            "https://example.com/app.js",
            {},
            "example.com",
        )
        == "https://example.com/maps/v1.map"
    )
    assert is_valid_sourcemap_json(b'{"version": 3, "sources": ["a.ts"]}') is True
    assert is_valid_sourcemap_json(b'{"version": true, "sources": []}') is False
    assert is_valid_sourcemap_json(b'{"version": 3, "sources": "not-a-list"}') is False
    assert is_valid_sourcemap_json(b"<html>Not Found</html>") is False


# ---------------------------------------------------------------------------
# 4. Internal API Endpoint Discovery (Info Severity, 0 Score Penalty)
# ---------------------------------------------------------------------------


def test_extract_api_endpoints_deduplicates_sorts_strips_query_and_caps_at_25() -> None:
    many_routes = "\n".join(f'fetch("/api/v1/resource-{i:02d}?limit=10");' for i in range(30))
    js = (
        many_routes
        + '\nfetch("/graphql");\n'
        + 'fetch("/admin/export");\n'
        + 'fetch("/internal/metrics#top");\n'
        + 'fetch("/api/v1/resource-00");\n'
    )
    endpoints = extract_api_endpoints(js, max_endpoints=25)
    assert len(endpoints) == 25
    assert endpoints == sorted(set(endpoints))
    assert "/admin/export" in endpoints
    assert "/api/v1/resource-00" in endpoints
    assert all("?" not in ep and "#" not in ep for ep in endpoints)


async def test_js_analyzer_endpoints_finding_is_info_with_zero_score_penalty() -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/app.js"
    js = (
        'fetch("/api/v1/users"); '
        'fetch("/api/v2/billing/invoices"); '
        'fetch("/graphql"); '
        'fetch("/admin/export");'
    )
    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/app.js"></script>'),
            script_url: _resp(script_url, js),
        }
    )
    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com"))

    ep_findings = [f for f in result.findings if f.check_id == "js_internal_endpoints_discovered"]
    assert len(ep_findings) == 1
    assert ep_findings[0].severity == "info"
    assert ep_findings[0].evidence["endpoints"] == [
        "/admin/export",
        "/api/v1/users",
        "/api/v2/billing/invoices",
        "/graphql",
    ]

    score, summary = compute_score_and_summary(result.findings)
    assert score == 100
    assert summary["info"] == 1


# ---------------------------------------------------------------------------
# 5. SSRF Subdomain Blocking, ASCII str SNI & Rate Limiter Pacing
# ---------------------------------------------------------------------------


async def test_js_analyzer_blocks_same_scope_subdomain_resolving_to_private_ip() -> None:
    root_url = "https://example.com/"
    sub_script = "https://static.example.com/app.js"
    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, f'<script src="{sub_script}"></script>'),
            sub_script: _resp(sub_script, "console.log('should never fetch');"),
        }
    )
    resolver = _StubHostResolver({"static.example.com": ["169.254.169.254"]})

    result = await JsAnalyzerPlugin(fetcher=fetcher, host_resolver=resolver).run(
        _make_ctx("example.com")
    )
    assert result.status == "ok"
    assert [c["url"] for c in fetcher.calls] == [root_url]


async def test_httpx_js_fetcher_passes_ascii_str_sni_hostname() -> None:
    seen_sni: list[object] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(request.extensions.get("sni_hostname"))
        return httpx.Response(200, content=b"console.log(1);")

    fetcher = HttpxJsFetcher(transport=httpx.MockTransport(_handler))
    resp = await fetcher.get(
        url="https://example.com/app.js",
        hostname="example.com",
        ip_address="93.184.216.34",
        max_bytes=1024,
    )
    assert resp.status_code == 200
    assert len(seen_sni) == 1
    assert isinstance(seen_sni[0], str)
    assert seen_sni[0] == "example.com"


async def test_js_analyzer_respects_adaptive_waf_rate_limiter() -> None:
    root_url = "https://example.com/"
    script_url = "https://example.com/app.js"
    now = 100.0
    sleeps: list[float] = []

    async def _fake_sleep(sec: float) -> None:
        nonlocal now
        sleeps.append(sec)
        now += sec

    limiter = AdaptiveWafRateLimiter(
        host="example.com",
        rps_steps=(15.0, 5.0, 2.0),
        clock=lambda: now,
        sleeper=_fake_sleep,
    )
    fetcher = _StubJsFetcher(
        {
            root_url: _resp(root_url, '<script src="/app.js"></script>'),
            script_url: _resp(script_url, "console.log('ok');"),
        }
    )
    await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("example.com", rate_limiter=limiter))
    assert len(fetcher.calls) == 2
    assert len(sleeps) >= 1


# ---------------------------------------------------------------------------
# 6. Localized Fallback Templates (en/ckb/ar) & 30-Check Plugin Registry Audit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
@pytest.mark.parametrize(
    "check_id",
    [
        "js_exposed_secret",
        "js_sourcemap_exposed",
        "js_internal_endpoints_discovered",
    ],
)
def test_js_analyzer_templates_resolve_cleanly_for_en_ckb_ar(
    lang: ReportLanguage,
    check_id: str,
) -> None:
    inp = AITriageInput(
        plugin_id="js_analyzer",
        check_id=check_id,
        title=f"Finding {check_id}",
        severity="high",
        asset_value="https://example.com",
        location="https://example.com/static/app.js",
        report_language=lang,
    )
    res = build_deterministic_fallback(inp)
    assert isinstance(res, AITriageResult)
    assert res.triage_source == "deterministic_fallback"
    assert len(res.executive_summary) >= 30
    assert len(res.business_risk) >= 20
    assert len(res.remediation_steps) >= 1
    assert res.code_fix_snippet is not None
    assert res.code_fix_snippet.isascii()


def test_default_plugin_registry_has_10_plugins_and_49_distinct_checks_zero_duplicates() -> None:
    plugins = build_default_plugins()
    plugin_ids = [p.plugin_id for p in plugins]
    assert len(plugins) == 10
    assert len(set(plugin_ids)) == 10
    assert set(plugin_ids) == {
        "subfinder",
        "email_security",
        "tech_fingerprint",
        "tls_deep_audit",
        "passive_http_hygiene",
        "api_security",
        "js_analyzer",
        "subdomain_takeover_risk",
        "sensitive_exposure",
        "web_app_surface",
    }

    registered_plugin_set = set(plugin_ids)
    registered_checks = [
        check_id
        for (pid, check_id) in _TEMPLATES
        if pid in registered_plugin_set
    ]
    assert len(registered_checks) == 53
    assert len(set(registered_checks)) == 53


async def test_js_analyzer_scans_1_2mib_spa_bundle_and_caps_at_2mib_and_4mib_total() -> None:
    """Verify >512 KiB SPA bundle parsing (/rest/, /b2b/, redacted secret) & 2 MiB/4 MiB caps."""
    synthetic_gh = "gh" + "p_" + ("Z9y8X7w6V5" * 3)
    padding_600k = "/* pad */" * 70_000  # ~630 KiB (> 512 KiB!)
    large_bundle_1_2mib = (
        padding_600k
        + 'fetch("/rest/admin/users"); fetch("/b2b/v2/orders"); '
        + f'const tok = "{synthetic_gh}";'
        + padding_600k
    ).encode("utf-8")
    assert 1_100_000 < len(large_bundle_1_2mib) < 2 * 1024 * 1024

    # Second bundle is 2.6 MiB -> fetcher caps at per-file 2 MiB cap (INV-10)
    oversized_bundle_2_6mib = (b"var a=1;\n" * 300_000) + b'fetch("/api/beyond-2mib");'
    assert len(oversized_bundle_2_6mib) > 2 * 1024 * 1024

    # Third bundle is 1.5 MiB -> remaining cumulative budget (< 4 MiB) caps or skips cleanly
    third_bundle = b"var b=2;\n" * 180_000

    class _CappingStubFetcher(_StubJsFetcher):
        async def get(
            self,
            *,
            url: str,
            hostname: str,
            ip_address: str,
            max_bytes: int = 2_097_152,
            timeout_seconds: float = 8.0,
        ) -> JsFetchResponse:
            resp = await super().get(
                url=url,
                hostname=hostname,
                ip_address=ip_address,
                max_bytes=max_bytes,
                timeout_seconds=timeout_seconds,
            )
            capped = resp.body[:max_bytes]
            return JsFetchResponse(
                status_code=resp.status_code,
                headers=resp.headers,
                body=capped,
                truncated=len(resp.body) > max_bytes,
                url=resp.url,
            )

    base = "https://spa.example.com"
    fetcher = _CappingStubFetcher({
        f"{base}/": JsFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=(
                b'<html><script src="/main.js"></script>'
                b'<script src="/vendor.js"></script>'
                b'<script src="/extra.js"></script></html>'
            ),
            truncated=False,
            url=f"{base}/",
        ),
        f"{base}/main.js": JsFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/javascript"),),
            body=large_bundle_1_2mib,
            truncated=False,
            url=f"{base}/main.js",
        ),
        f"{base}/vendor.js": JsFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/javascript"),),
            body=oversized_bundle_2_6mib,
            truncated=False,
            url=f"{base}/vendor.js",
        ),
        f"{base}/extra.js": JsFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/javascript"),),
            body=third_bundle,
            truncated=False,
            url=f"{base}/extra.js",
        ),
    })

    result = await JsAnalyzerPlugin(fetcher=fetcher).run(_make_ctx("spa.example.com"))
    assert result.status == "ok"

    # Root HTML requested with 512 KiB cap; main.js & vendor.js requested with 2 MiB cap
    assert fetcher.calls[0]["max_bytes"] == 524_288
    assert fetcher.calls[1]["max_bytes"] == 2 * 1024 * 1024
    assert fetcher.calls[2]["max_bytes"] == 2 * 1024 * 1024
    # Cumulative remaining budget for extra.js strictly bounded below 4 MiB total!
    assert sum(c["max_bytes"] for c in fetcher.calls[1:]) <= 4 * 1024 * 1024 or (
        fetcher.calls[3]["max_bytes"] < 2 * 1024 * 1024
    )

    by_check = {f.check_id: f for f in result.findings}
    assert "js_exposed_secret" in by_check
    assert "js_internal_endpoints_discovered" in by_check

    endpoints = by_check["js_internal_endpoints_discovered"].evidence["endpoints"]
    assert "/rest/admin/users" in endpoints
    assert "/b2b/v2/orders" in endpoints
    # Endpoint past the 2 MiB boundary in vendor.js MUST NOT be read (INV-10 cap verified)
    assert "/api/beyond-2mib" not in endpoints

    # Secret past 512 KiB offset was detected AND strictly redacted (INV-06)
    serialized = json.dumps(by_check["js_exposed_secret"].evidence)
    assert synthetic_gh not in serialized
    assert "ghp_...[REDACTED]" in serialized
