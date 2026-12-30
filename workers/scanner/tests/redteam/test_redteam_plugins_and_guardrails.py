"""Build #25 Pillar 3 Red-Team: PDF XSS/SSTI/BiDi, Worker Well-Known, Plugins & Rate Limiter."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Literal

import httpx
import pytest

from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import (
    AdaptiveWafRateLimiter,
    HttpxWellKnownReverifier,
    WafThrottlingAbortError,
)
from scanner_worker.plugins.email_security_plugin import EmailSecurityPlugin
from scanner_worker.plugins.js_analyzer_plugin import HttpxJsFetcher, JsAnalyzerPlugin
from scanner_worker.plugins.takeover_risk_plugin import (
    HttpxTakeoverClient,
    SubdomainTakeoverRiskPlugin,
)
from scanner_worker.plugins.tls_deep_audit_plugin import hostname_matches_san
from scanner_worker.reporting import (
    DenyAllURLFetcher,
    ExecutiveReportData,
    ReportFindingEntry,
    compile_html_to_pdf,
    render_report_html,
)


class _StaticPublicResolver:
    async def resolve_ips(self, hostname: str) -> list[str]:
        _ = hostname
        return ["93.184.216.34"]


# ---------------------------------------------------------------------------
# 1. INV-09 PDF XSS, SSTI, External Fetch & Unicode BiDi Override Attack
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_redteam_pdf_blocks_xss_ssti_ssrf_and_strips_unicode_bidi_overrides(
    lang: Literal["en", "ckb", "ar"],
) -> None:
    hostile_title = (
        '<script>alert("xss")</script>'
        '<img src="http://169.254.169.254/ssrf">'
        "{{ 7 * 7 }} {% print(1337) %} "
        "\u202eEVIL_OVERRIDE\u2066ISOLATE\u2069"
    )
    hostile_css_inject = '@import url("http://evil.invalid/leak.css"); \u202egnp.exe'

    data = ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Acme \u202eCorp <script>1</script>",
        domain_hostname="target.example.com",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=lang,
        security_score=65,
        severity_counts={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        executive_overview=f"Overview with {hostile_css_inject}",
        findings=[
            ReportFindingEntry(
                title=hostile_title,
                severity="critical",
                plugin_id="passive_http_hygiene",
                target="https://target.example.com/\u202eoverride",
                cwe_id="CWE-79",
                status="open",
                executive_summary=hostile_title,
                business_risk=hostile_css_inject,
                remediation_steps=[f"Fix {hostile_title}"],
                code_fix_snippet=f"# {hostile_css_inject}",
                evidence={"raw_header": hostile_title, "css": hostile_css_inject},
            )
        ],
    )

    rendered_html = render_report_html(data)
    # Zero unescaped script/img tags
    assert "<script>" not in rendered_html.lower()
    assert '<img src="http://169.254.169.254' not in rendered_html
    # Zero SSTI template evaluation
    assert "{{ 7 * 7 }}" in rendered_html
    assert ">49<" not in rendered_html
    assert "1337" in rendered_html  # literal source preserved, never executed
    # Zero raw Unicode BiDi override/isolate characters
    for ch in ("\u202e", "\u2066", "\u2069", "\u202a", "\u202b"):
        assert ch not in rendered_html

    fetcher = DenyAllURLFetcher()
    pdf_bytes, used_fetcher = compile_html_to_pdf(rendered_html, url_fetcher=fetcher)
    assert pdf_bytes.startswith(b"%PDF-")
    assert used_fetcher.blocked_attempts == 0
    assert used_fetcher.fetch_attempt_count == 0


# ---------------------------------------------------------------------------
# 2. Worker Phase 0 /.well-known SSRF, HTML Spoof, 16 KiB Bomb & CT Compare
# ---------------------------------------------------------------------------


async def test_redteam_worker_well_known_blocks_ssrf_redirects_html_and_16kib_bomb() -> None:
    expected_token = f"secscan-verify={'b' * 64}"

    # 302 -> AWS IMDS
    v_imds = HttpxWellKnownReverifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        ),
    )
    r_imds = await v_imds.verify_token("worker-target.example.com", expected_token)
    assert r_imds.verified is False
    assert r_imds.reason == "redirect_not_allowed"

    # 301 -> IPv4-mapped IPv6 loopback
    v_v6 = HttpxWellKnownReverifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                301,
                headers={"Location": "http://[::ffff:127.0.0.1]/"},
            )
        ),
    )
    r_v6 = await v_v6.verify_token("worker-target.example.com", expected_token)
    assert r_v6.verified is False
    assert r_v6.reason == "redirect_not_allowed"

    # 200 text/html spoof
    v_html = HttpxWellKnownReverifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=f"<!--\n{expected_token}\n-->".encode(),
            )
        ),
    )
    r_html = await v_html.verify_token("worker-target.example.com", expected_token)
    assert r_html.verified is False
    assert r_html.reason == "html_content_type_rejected"

    # Streamed 16 KiB body bomb (> 4 KiB cap) -> rejected cleanly
    chunks_sent = 0

    class _BombStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_sent
            chunks_sent += 1
            yield (expected_token + "\n" + "Z" * 950).encode("ascii")
            for _ in range(15):
                chunks_sent += 1
                yield b"Q" * 1024

    v_bomb = HttpxWellKnownReverifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                stream=_BombStream(),
            )
        ),
    )
    r_bomb = await v_bomb.verify_token("worker-target.example.com", expected_token)
    assert r_bomb.verified is False
    assert r_bomb.reason == "response_too_large"
    assert chunks_sent < 10

    # Off-by-one token mismatch
    v_off = HttpxWellKnownReverifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                content=f"secscan-verify={'b' * 63}c\n".encode("ascii"),
            )
        ),
    )
    r_off = await v_off.verify_token("worker-target.example.com", expected_token)
    assert r_off.verified is False
    assert r_off.reason == "token_mismatch"


# ---------------------------------------------------------------------------
# 3. JsAnalyzerPlugin Hostile Target Defense (Scope, Soft-404, 2 MiB Cap, INV-06)
# ---------------------------------------------------------------------------


async def test_redteam_js_analyzer_scope_soft404_body_cap_and_secret_masking() -> None:
    requested_hosts: list[str] = []
    # Construct synthetic secret via concatenation (PUSH_PROTECTION_CLEAN).
    synthetic_stripe = "sk_" + "live_" + "RedTeamTestSecret9876543210"

    html_page = (
        "<html><head>"
        '<script src="https://attacker.example/evil.js"></script>'
        '<script src="/static/app.js"></script>'
        '<script src="/static/huge.js"></script>'
        "</head><body>ok</body></html>"
    )
    app_js = (
        f'const key = "{synthetic_stripe}";\n'
        'fetch("/api/v1/internal/config");\n'
        "//# sourceMappingURL=app.js.map\n"
    )

    class _HugeJsStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            # Stream 3 MiB (> 2 MiB INV-10 cap)
            chunk = b"// padding " + b"A" * 65_525
            for _ in range(48):
                yield chunk

    def _handler(request: httpx.Request) -> httpx.Response:
        host_hdr = request.headers.get("host", "")
        requested_hosts.append(host_hdr)
        path = request.url.path
        if path == "/":
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=html_page)
        if path == "/static/app.js":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/javascript"},
                text=app_js,
            )
        if path == "/static/app.js.map":
            # Hostile HTML soft-404 -> MUST NOT trigger source map exposure finding!
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<!doctype html><html><body>Not Found</body></html>",
            )
        if path == "/static/huge.js":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/javascript"},
                stream=_HugeJsStream(),
            )
        return httpx.Response(404)

    plugin = JsAnalyzerPlugin(
        fetcher=HttpxJsFetcher(transport=httpx.MockTransport(_handler)),
        host_resolver=_StaticPublicResolver(),
    )
    ctx = PluginContext(
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        scan_job_id=uuid.uuid4(),
        hostname="app.example.com",
        resolved_ips=("93.184.216.34",),
        env="production",
    )

    result = await plugin.run(ctx)
    assert result.error is None
    # Third-party attacker script MUST NEVER be fetched!
    assert all("attacker.example" not in h for h in requested_hosts)

    check_ids = [f.check_id for f in result.findings]
    # Soft-404 HTML .js.map MUST produce zero source-map finding!
    assert "js_exposed_sourcemap" not in check_ids
    # Synthetic secret detected, AND raw secret MUST NEVER leak into evidence or title!
    secret_findings = [f for f in result.findings if f.check_id == "js_exposed_secret"]
    assert len(secret_findings) == 1
    serialized_ev = str(secret_findings[0].evidence) + secret_findings[0].title
    assert synthetic_stripe not in serialized_ev
    assert "[REDACTED]" in serialized_ev


# ---------------------------------------------------------------------------
# 4. TLS RFC 6125 Wildcard + IDN ASCII SNI, Takeover Passive, SPF Loop & WAF Limiter
# ---------------------------------------------------------------------------


def test_redteam_tls_rfc6125_wildcard_san_and_idn_ascii_sni() -> None:
    assert hostname_matches_san("api.example.com", ["*.example.com"]) is True
    assert hostname_matches_san("a.b.example.com", ["*.example.com"]) is False
    assert hostname_matches_san("example.com", ["*.example.com"]) is False

    # IDN / Punycode normalization produces pure ASCII str (never bytes, never crash)
    idn_host = "münchen.example.com"
    ascii_sni = idn_host.encode("idna").decode("ascii")
    assert isinstance(ascii_sni, str)
    assert ascii_sni == "xn--mnchen-3ya.example.com"
    assert hostname_matches_san(idn_host, [ascii_sni]) is True


async def test_redteam_takeover_plugin_strictly_passive_and_zero_fp_on_healthy_cname() -> None:
    methods_used: list[str] = []

    class _HealthyCnameDns:
        async def query_cname(self, hostname: str) -> str | None:
            return "healthy-site.github.io" if hostname == "docs.example.com" else None

        async def target_is_nxdomain(self, cname_target: str) -> bool:
            _ = cname_target
            return False

    def _healthy_handler(request: httpx.Request) -> httpx.Response:
        methods_used.append(request.method)
        return httpx.Response(200, text="<html><body>Welcome to Acme Docs</body></html>")

    plugin = SubdomainTakeoverRiskPlugin(
        dns_resolver=_HealthyCnameDns(),
        http_client=HttpxTakeoverClient(transport=httpx.MockTransport(_healthy_handler)),
        host_resolver=_StaticPublicResolver(),
    )
    ctx = PluginContext(
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        scan_job_id=uuid.uuid4(),
        hostname="example.com",
        resolved_ips=("93.184.216.34",),
        discovered_hosts=("docs.example.com",),
        env="production",
    )

    result = await plugin.run(ctx)
    assert result.error is None
    assert result.findings == ()
    assert methods_used == ["GET"]  # Strictly read-only passive GET


async def test_redteam_email_plugin_handles_circular_spf_within_rfc7208_cap() -> None:
    class _CircularSpfDns:
        async def query_txt(self, hostname: str) -> list[str]:
            if hostname == "loop.example.com":
                # Self-referencing + >10 include mechanisms
                includes = " ".join(f"include:s{i}.loop.example.com" for i in range(12))
                return [f"v=spf1 include:loop.example.com {includes} ~all"]
            if hostname == "_dmarc.loop.example.com":
                return ["v=DMARC1; p=reject; rua=mailto:sec@loop.example.com"]
            return []

        async def query_mx(self, hostname: str) -> list[str]:
            _ = hostname
            return ["10 mail.loop.example.com."]

        async def query_caa(self, hostname: str) -> list[str]:
            _ = hostname
            return ['0 issue "letsencrypt.org"']

    plugin = EmailSecurityPlugin(resolver=_CircularSpfDns())
    ctx = PluginContext(
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        scan_job_id=uuid.uuid4(),
        hostname="loop.example.com",
        resolved_ips=("93.184.216.34",),
        env="production",
    )

    result = await plugin.run(ctx)
    assert result.error is None
    assert any(f.check_id == "email_spf_lookup_limit_exceeded" for f in result.findings)


async def test_redteam_waf_rate_limiter_clamps_tarpit_retry_after_and_aborts_on_429_flood() -> None:
    now = [100.0]
    slept: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = AdaptiveWafRateLimiter(
        host="tarpit.example.com",
        rps_steps=(2.0,),
        consecutive_429_threshold=5,
        max_retry_after_seconds=15.0,
        clock=lambda: now[0],
        sleeper=_fake_sleep,
    )

    # Hostile Retry-After: 86400 (24h tarpit) MUST be clamped to <= 15.0s!
    limiter.record_response(429, retry_after_header="86400")
    assert limiter.cooldown_until - now[0] == pytest.approx(15.0)
    await limiter.acquire()
    assert slept[-1] <= 15.0

    # 4 more consecutive 429s (total 5) MUST abort cleanly via WafThrottlingAbortError
    limiter.record_response(429)
    limiter.record_response(429)
    limiter.record_response(429)
    with pytest.raises(WafThrottlingAbortError):
        limiter.record_response(429)
