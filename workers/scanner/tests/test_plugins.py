"""Deterministic unit tests for PassiveHttpHygienePlugin and DnsHygienePlugin."""

import uuid

import dns.exception
import httpx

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
        return self._responses[url]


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
