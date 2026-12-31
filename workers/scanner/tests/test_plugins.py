"""Deterministic unit tests for PassiveHttpHygienePlugin and DnsHygienePlugin."""

import uuid

import dns.exception
import httpx

from scanner_worker.ai.base import AITriageInput, ReportLanguage
from scanner_worker.ai.templates import build_deterministic_fallback
from scanner_worker.contracts import PluginContext
from scanner_worker.plugins.dns_hygiene_plugin import DnsHygienePlugin
from scanner_worker.plugins.passive_http_plugin import (
    FetchedHTTPResponse,
    HttpxFetcher,
    PassiveHttpHygienePlugin,
)


class _StubFetcher:
    def __init__(self, responses: dict[str, FetchedHTTPResponse]) -> None:
        self._responses = responses
        self.called_urls: list[str] = []

    async def fetch(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> FetchedHTTPResponse:
        self.called_urls.append(url)
        if url in self._responses:
            return self._responses[url]
        return FetchedHTTPResponse(
            status_code=404,
            headers=(),
            body_preview="Not Found",
            final_scheme="https",
            url=url,
        )


class _StubHostResolver:
    def __init__(self, ips_by_host: dict[str, list[str]]) -> None:
        self._ips = ips_by_host

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips.get(hostname, []))


class _StubDNSLookup:
    def __init__(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self._records = records or {}
        self._error = error

    async def resolve_records(self, qname: str, rdtype: str) -> list[str]:
        if self._error is not None:
            raise self._error
        return list(self._records.get((qname, rdtype), []))


def _make_ctx(hostname: str = "app.example.com") -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
    )


async def test_passive_http_plugin_weak_site_emits_findings_and_redacts_cookie() -> None:
    ctx = _make_ctx()
    synthetic_cookie = "demo_cookie_" + "val_998877665544"
    fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=200,
            headers=(
                ("Server", "nginx/1.24.0"),
                ("X-Powered-By", "Express/4.18"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
                ("Set-Cookie", f"session_id={synthetic_cookie}; Path=/"),
            ),
            body_preview="<html>ok</html>",
            final_scheme="https",
            url="https://app.example.com/",
        ),
        "https://app.example.com/.well-known/security.txt": FetchedHTTPResponse(
            status_code=404,
            headers=(),
            body_preview="Not Found",
            final_scheme="https",
            url="https://app.example.com/.well-known/security.txt",
        ),
    })

    result = await PassiveHttpHygienePlugin(fetcher=fetcher).run(ctx)

    assert result.error is None
    assert len(result.assets) == 1
    assert result.assets[0].asset_type == "http_service"
    assert result.assets[0].value == "https://app.example.com"

    by_check = {f.check_id: f for f in result.findings}
    assert set(by_check.keys()) == {
        "missing_hsts",
        "missing_csp",
        "missing_x_content_type_options",
        "missing_clickjacking_protection",
        "permissive_cors_credentials",
        "insecure_cookie_flags",
        "server_version_disclosure",
        "MISSING_REFERRER_POLICY",
        "MISSING_PERMISSIONS_POLICY",
        "missing_security_txt",
    }
    assert by_check["permissive_cors_credentials"].severity == "high"
    assert synthetic_cookie not in str(by_check["insecure_cookie_flags"].evidence)


async def test_passive_http_plugin_hardened_site_emits_zero_findings() -> None:
    ctx = _make_ctx()
    fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=200,
            headers=(
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                ("Server", "cloudflare"),
                ("Set-Cookie", "sid=opaque; Secure; HttpOnly; SameSite=Strict"),
            ),
            body_preview="<html>ok</html>",
            final_scheme="https",
            url="https://app.example.com/",
        ),
        "https://app.example.com/.well-known/security.txt": FetchedHTTPResponse(
            status_code=200,
            headers=(),
            body_preview="Contact: mailto:security@example.com",
            final_scheme="https",
            url="https://app.example.com/.well-known/security.txt",
        ),
    })

    result = await PassiveHttpHygienePlugin(fetcher=fetcher).run(ctx)
    assert result.error is None
    assert len(result.assets) == 1
    assert result.findings == ()


async def test_passive_http_plugin_blocks_ssrf_redirect_before_fetching_target() -> None:
    ctx = _make_ctx()
    fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=302,
            headers=(("Location", "http://169.254.169.254/latest/meta-data/"),),
            body_preview="",
            final_scheme="https",
            url="https://app.example.com/",
        )
    })

    result = await PassiveHttpHygienePlugin(
        fetcher=fetcher,
        host_resolver=_StubHostResolver({}),
    ).run(ctx)

    assert result.error is not None
    assert "Blocked" in result.error
    assert fetcher.called_urls == ["https://app.example.com/"]


async def test_dns_hygiene_plugin_flags_missing_spf_dmarc_and_caa() -> None:
    ctx = _make_ctx("corp.example.com")
    lookup = _StubDNSLookup({
        ("corp.example.com", "MX"): ["10 mail.example.com."],
        ("corp.example.com", "TXT"): [],
        ("_dmarc.corp.example.com", "TXT"): [],
        ("corp.example.com", "CAA"): [],
    })

    result = await DnsHygienePlugin(lookup=lookup).run(ctx)
    assert result.error is None
    by_check = {f.check_id: f for f in result.findings}
    assert set(by_check.keys()) == {"missing_spf", "missing_dmarc", "missing_caa"}
    assert by_check["missing_spf"].severity == "medium"
    assert by_check["missing_dmarc"].severity == "medium"
    assert by_check["missing_caa"].severity == "low"


async def test_dns_hygiene_plugin_flags_plus_all_spf_and_p_none_dmarc() -> None:
    ctx = _make_ctx("weakdns.example.com")
    lookup = _StubDNSLookup({
        ("weakdns.example.com", "MX"): ["10 mx.example.com."],
        ("weakdns.example.com", "TXT"): ["v=spf1 ip4:93.184.216.34 +all"],
        ("_dmarc.weakdns.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:sec@example.com"],
        ("weakdns.example.com", "CAA"): ['0 issue "letsencrypt.org"'],
    })

    result = await DnsHygienePlugin(lookup=lookup).run(ctx)
    assert result.error is None
    by_check = {f.check_id: f for f in result.findings}
    assert set(by_check.keys()) == {"permissive_spf_all", "weak_dmarc_policy"}
    assert by_check["permissive_spf_all"].severity == "high"
    assert by_check["weak_dmarc_policy"].severity == "low"


async def test_dns_hygiene_plugin_hardened_dns_returns_zero_findings() -> None:
    ctx = _make_ctx("gooddns.example.com")
    lookup = _StubDNSLookup({
        ("gooddns.example.com", "MX"): ["10 mx.example.com."],
        ("gooddns.example.com", "TXT"): ["v=spf1 include:_spf.example.com -all"],
        ("_dmarc.gooddns.example.com", "TXT"): ["v=DMARC1; p=reject; pct=100"],
        ("gooddns.example.com", "CAA"): ['0 issue "letsencrypt.org"'],
    })

    result = await DnsHygienePlugin(lookup=lookup).run(ctx)
    assert result.error is None
    assert result.findings == ()


async def test_dns_hygiene_plugin_reports_transient_dns_timeout_as_plugin_error() -> None:
    ctx = _make_ctx("timeout.example.com")
    timeout_exc = dns.exception.Timeout.__new__(dns.exception.Timeout)
    result = await DnsHygienePlugin(lookup=_StubDNSLookup(error=timeout_exc)).run(ctx)
    assert result.error is not None
    assert result.findings == ()


async def test_httpx_fetcher_passes_sni_hostname_as_str_never_bytes() -> None:
    captured_requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, text="ok")

    fetcher = HttpxFetcher(transport=httpx.MockTransport(_handler))

    https_resp = await fetcher.fetch(
        url="https://example.com/",
        hostname="example.com",
        ip_address="93.184.216.34",
        timeout_seconds=5.0,
    )
    http_resp = await fetcher.fetch(
        url="http://example.com/",
        hostname="example.com",
        ip_address="93.184.216.34",
        timeout_seconds=5.0,
    )

    assert https_resp.status_code == 200
    assert http_resp.status_code == 200
    assert len(captured_requests) == 2

    https_sni = captured_requests[0].extensions.get("sni_hostname")
    assert isinstance(https_sni, str)
    assert not isinstance(https_sni, bytes)
    assert https_sni == "example.com"
    assert "sni_hostname" not in captured_requests[1].extensions


async def test_passive_http_flags_unsafe_referrer_policy_and_permissions_policy() -> None:
    ctx = _make_ctx()
    fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=200,
            headers=(
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "unsafe-url"),
            ),
            body_preview="<html>ok</html>",
            final_scheme="https",
            url="https://app.example.com/",
        ),
        "https://app.example.com/.well-known/security.txt": FetchedHTTPResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body_preview="Contact: mailto:sec@example.com\nExpires: 2028-01-01T00:00:00Z",
            final_scheme="https",
            url="https://app.example.com/.well-known/security.txt",
        ),
    })

    result = await PassiveHttpHygienePlugin(fetcher=fetcher).run(ctx)
    by_check = {f.check_id: f for f in result.findings}
    assert set(by_check.keys()) == {"MISSING_REFERRER_POLICY", "MISSING_PERMISSIONS_POLICY"}
    assert by_check["MISSING_REFERRER_POLICY"].severity == "low"
    assert by_check["MISSING_PERMISSIONS_POLICY"].severity == "info"

    # Verify en/ckb/ar templates exist for both new header checks
    for lang in ("en", "ckb", "ar"):
        typed_lang: ReportLanguage = lang
        check_ids = (
            "MISSING_REFERRER_POLICY",
            "MISSING_PERMISSIONS_POLICY",
            "missing_security_txt",
        )
        for cid in check_ids:
            triage = build_deterministic_fallback(
                AITriageInput(
                    plugin_id="passive_http_hygiene",
                    check_id=cid,
                    title=cid,
                    severity="info",
                    asset_value="https://app.example.com",
                    location="https://app.example.com/",
                    report_language=typed_lang,
                )
            )
            assert len(triage.executive_summary) >= 30
            assert len(triage.business_risk) >= 20


async def test_passive_http_rfc9116_security_txt_fallback_and_spa_soft404_immunity() -> None:
    ctx = _make_ctx()
    base_headers = (
        ("Strict-Transport-Security", "max-age=31536000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Feature-Policy", "geolocation 'none'"),
    )

    # 1. SPA returning 200 OK HTML on both /.well-known/security.txt and /security.txt MUST fail
    spa_fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=200,
            headers=base_headers,
            body_preview="<!doctype html><html><body>SPA</body></html>",
            final_scheme="https",
            url="https://app.example.com/",
        ),
        "https://app.example.com/.well-known/security.txt": FetchedHTTPResponse(
            status_code=200,
            headers=(("Content-Type", "text/html; charset=utf-8"),),
            body_preview="<!doctype html><html><body>Contact: fake html</body></html>",
            final_scheme="https",
            url="https://app.example.com/.well-known/security.txt",
        ),
        "https://app.example.com/security.txt": FetchedHTTPResponse(
            status_code=200,
            headers=(("Content-Type", "text/html; charset=utf-8"),),
            body_preview="<!doctype html><html><body>SPA Fallback</body></html>",
            final_scheme="https",
            url="https://app.example.com/security.txt",
        ),
    })
    res_spa = await PassiveHttpHygienePlugin(fetcher=spa_fetcher).run(ctx)
    assert [f.check_id for f in res_spa.findings] == ["missing_security_txt"]

    # 2. Valid RFC 9116 Contact: on /security.txt fallback passes cleanly (0 findings)
    fb_fetcher = _StubFetcher({
        "https://app.example.com/": FetchedHTTPResponse(
            status_code=200,
            headers=base_headers,
            body_preview="<html>ok</html>",
            final_scheme="https",
            url="https://app.example.com/",
        ),
        "https://app.example.com/.well-known/security.txt": FetchedHTTPResponse(
            status_code=404,
            headers=(("Content-Type", "text/plain"),),
            body_preview="Not Found",
            final_scheme="https",
            url="https://app.example.com/.well-known/security.txt",
        ),
        "https://app.example.com/security.txt": FetchedHTTPResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body_preview="Contact: https://example.com/security\nPreferred-Languages: en",
            final_scheme="https",
            url="https://app.example.com/security.txt",
        ),
    })
    res_fb = await PassiveHttpHygienePlugin(fetcher=fb_fetcher).run(ctx)
    assert res_fb.findings == ()
