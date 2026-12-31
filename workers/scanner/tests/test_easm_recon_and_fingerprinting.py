"""Comprehensive unit & integration tests for Build #12: WAF limiter, EASM recon, email, tech."""

import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai import (
    AITriageInput,
    AITriagePipeline,
    AITriageResult,
    TwoTierAICache,
    build_deterministic_fallback,
    compute_semantic_cache_key,
)
from scanner_worker.ai.base import ReportLanguage
from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import (
    BaseScannerPlugin,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.db import (
    assets_table,
    create_worker_engine,
    create_worker_session_factory,
)
from scanner_worker.guardrails import (
    AdaptiveWafRateLimiter,
    SubprocessResult,
    WafThrottlingAbortError,
)
from scanner_worker.plugins.email_security_plugin import (
    EmailSecurityPlugin,
    count_spf_dns_lookups,
)
from scanner_worker.plugins.subfinder_plugin import (
    CrtShCtClient,
    SubfinderPlugin,
    is_in_scope_subdomain,
)
from scanner_worker.plugins.tech_fingerprint_plugin import (
    TechFingerprintPlugin,
    TechProbeResponse,
    fingerprint_http_response,
)
from scanner_worker.plugins.wildcard_filter import WildcardFilter
from scanner_worker.worker import build_default_plugins, run_scan_job


def _make_ctx(
    hostname: str = "example.com",
    *,
    max_hosts: int = 15,
    rate_limiter: AdaptiveWafRateLimiter | None = None,
    allow_mock_hosts: frozenset[str] = frozenset(),
    env: str = "production",
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
        allow_mock_hosts=allow_mock_hosts,
        env=env,
        max_hosts=max_hosts,
        discovered_hosts=[hostname],
        tech_stack_map={},
        rate_limiter=rate_limiter,
    )


class _StubCtClient:
    def __init__(self, hosts: set[str]) -> None:
        self._hosts = hosts
        self.called_domains: list[str] = []

    async def fetch_subdomains(self, root_domain: str) -> set[str]:
        self.called_domains.append(root_domain)
        return set(self._hosts)


class _StubDnsAddressResolver:
    def __init__(self, mapping: dict[str, set[str]], wildcard_ips: set[str] | None = None) -> None:
        self._mapping = mapping
        self._wildcard_ips = wildcard_ips or set()

    async def resolve_ips(self, hostname: str) -> set[str]:
        if hostname in self._mapping:
            return set(self._mapping[hostname])
        return set(self._wildcard_ips)


class _StubEmailResolver:
    def __init__(
        self,
        *,
        txt: dict[str, list[str]] | None = None,
        mx: dict[str, list[str]] | None = None,
        caa: dict[str, list[str]] | None = None,
    ) -> None:
        self._txt = txt or {}
        self._mx = mx or {}
        self._caa = caa or {}

    async def query_txt(self, hostname: str) -> list[str]:
        return list(self._txt.get(hostname.lower(), []))

    async def query_mx(self, hostname: str) -> list[str]:
        return list(self._mx.get(hostname.lower(), []))

    async def query_caa(self, hostname: str) -> list[str]:
        return list(self._caa.get(hostname.lower(), []))


class _StubTechProbeClient:
    def __init__(self, response: TechProbeResponse) -> None:
        self._response = response

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float = 8.0,
    ) -> TechProbeResponse:
        return self._response


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


# ===========================================================================
# 1. Adaptive WAF Rate Limiter (§7.3) Tests
# ===========================================================================


def test_waf_rate_limiter_steps_down_15_to_5_to_2_and_aborts_on_lowest_step() -> None:
    limiter = AdaptiveWafRateLimiter(host="target.example.com")
    assert limiter.current_rps == 15.0

    # 4 consecutive 429s stay at 15.0; 5th steps down to 5.0 and resets counter.
    for _ in range(4):
        assert limiter.record_response(429) == 15.0
    assert limiter.record_response(429) == 5.0
    assert limiter.consecutive_429 == 0

    # Next 5 consecutive 429s step down 5.0 -> 2.0.
    for _ in range(4):
        assert limiter.record_response(429) == 5.0
    assert limiter.record_response(429) == 2.0
    assert limiter.consecutive_429 == 0

    # Next 5 consecutive 429s at lowest step (2.0 RPS) raise WafThrottlingAbortError.
    for _ in range(4):
        assert limiter.record_response(429) == 2.0
    with pytest.raises(WafThrottlingAbortError) as exc_info:
        limiter.record_response(429)

    assert exc_info.value.host == "target.example.com"
    assert exc_info.value.current_rps == 2.0
    assert exc_info.value.consecutive_429 == 5


def test_waf_rate_limiter_non_429_resets_consecutive_counter() -> None:
    limiter = AdaptiveWafRateLimiter(host="target.example.com")
    for _ in range(4):
        limiter.record_response(429)
    assert limiter.consecutive_429 == 4

    assert limiter.record_response(200) == 15.0
    assert limiter.consecutive_429 == 0

    # Needs a full fresh streak of 5 consecutive 429s to step down.
    for _ in range(4):
        assert limiter.record_response(429) == 15.0
    assert limiter.record_response(429) == 5.0


async def test_waf_rate_limiter_clamps_tarpit_retry_after_and_paces_acquire() -> None:
    now = [100.0]
    sleeps: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        now[0] += delay

    limiter = AdaptiveWafRateLimiter(
        host="tarpit.example.com",
        rps_steps=(10.0, 2.0),
        max_retry_after_seconds=15.0,
        clock=lambda: now[0],
        sleeper=_fake_sleep,
    )

    # First acquire executes immediately (0 sleep), next slot is +0.1s.
    await limiter.acquire()
    assert sleeps == []
    await limiter.acquire()
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(0.1, abs=1e-6)

    # Tarpit sends Retry-After: 86400 -> MUST clamp to <= 15.0s!
    limiter.record_response(429, retry_after_header="86400")
    assert limiter.cooldown_until == pytest.approx(now[0] + 15.0, abs=1e-6)

    await limiter.acquire()
    assert sleeps[-1] == pytest.approx(15.0, abs=1e-6)


class _AlwaysThrottledHttpPlugin(BaseScannerPlugin):
    plugin_id = "throttled_http_probe"
    execution_phase: ExecutionPhase = "scan"
    timeout_seconds = 10.0

    async def run(self, ctx: PluginContext) -> PluginResult:
        assert ctx.rate_limiter is not None
        for _ in range(20):
            await ctx.rate_limiter.acquire()
            ctx.rate_limiter.record_response(429)
        return PluginResult(plugin_id=self.plugin_id, assets=(), findings=(), duration_ms=1)


class _HealthyNonHttpPlugin(BaseScannerPlugin):
    plugin_id = "healthy_non_http"
    execution_phase: ExecutionPhase = "probe"
    timeout_seconds = 10.0

    async def run(self, ctx: PluginContext) -> PluginResult:
        finding = UnifiedFinding(
            plugin_id="email_security",
            check_id="dns_caa_missing",
            asset_value=ctx.hostname,
            location=f"dns:CAA:{ctx.hostname}",
            title="Missing DNS CAA Record",
            severity="low",
            cwe_id="CWE-295",
            evidence={"hostname": ctx.hostname},
            remediation_summary="Publish CAA record.",
        )
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(),
            findings=(finding,),
            duration_ms=2,
        )


async def test_worker_catches_waf_abort_marks_throttled_aborted_and_completes_partial_scan(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)

    async with session_factory() as session:
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": org_id, "name": "WAF Test Org", "slug": f"waf-{org_id.hex[:10]}"},
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "is_verified, verified_at, verification_expires_at) "
                "VALUES (:id, :org_id, 'mock-target', :tok, TRUE, :now, :exp)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "tok": f"secscan-verify={'7' * 64}",
                "now": now,
                "exp": now + timedelta(days=90),
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'queued')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()

    async def _instant_sleep(_delay: float) -> None:
        return None

    fast_limiter = AdaptiveWafRateLimiter(
        host="mock-target",
        rps_steps=(15.0, 5.0, 2.0),
        consecutive_429_threshold=5,
        sleeper=_instant_sleep,
    )

    try:
        outcome = await run_scan_job(
            {
                "settings": settings,
                "session_factory": session_factory,
                "plugins": (_HealthyNonHttpPlugin(), _AlwaysThrottledHttpPlugin()),
                "rate_limiter": fast_limiter,
            },
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "partial"
        assert outcome["plugin_statuses"]["throttled_http_probe"] == "throttled_aborted"
        assert outcome["plugin_statuses"]["healthy_non_http"] == "ok"
        assert outcome["triaged_count"] >= 1
        assert outcome["report_storage_key"] == f"{org_id}/{scan_id}.pdf"
    finally:
        async with session_factory() as cleanup:
            await cleanup.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
            await cleanup.commit()


# ===========================================================================
# 2. SubfinderPlugin & Passive CT Scope Containment Tests
# ===========================================================================


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        ("example.com", "example.com"),
        ("API.Example.COM.", "api.example.com"),
        ("*.api.example.com", "api.example.com"),
        ("*.*.dev.example.com", "dev.example.com"),
        ("evil.com", None),
        ("notexample.com", None),
        ("example.com.evil.net", None),
        ("user@api.example.com", None),
        ("api.example.com:8080", None),
        ("api.example.com/path", None),
        ("127.0.0.1", None),
        ("bad host.example.com", None),
        ("a\x00.example.com", None),
    ],
)
def test_is_in_scope_subdomain_strict_containment(candidate: str, expected: str | None) -> None:
    assert is_in_scope_subdomain(candidate, "example.com") == expected


async def test_subfinder_plugin_filters_out_of_scope_prunes_wildcards_and_enforces_cap() -> None:
    ct_candidates = {
        "*.api.example.com",
        "portal.example.com",
        "blog.example.com",
        "staging.example.com",
        "wildcard-ghost.example.com",
        "evil.com",
        "notexample.com",
        "example.com.evil.net",
    }
    dns_resolver = _StubDnsAddressResolver(
        mapping={
            "api.example.com": {"93.184.216.34"},
            "blog.example.com": {"93.184.216.35"},
            "portal.example.com": {"93.184.216.36"},
            "staging.example.com": {"93.184.216.37"},
            "wildcard-ghost.example.com": {"198.51.100.99"},
        },
        wildcard_ips={"198.51.100.99"},
    )
    plugin = SubfinderPlugin(
        ct_client=_StubCtClient(ct_candidates),
        wildcard_filter=WildcardFilter(resolver=dns_resolver),
        binary="definitely-missing-subfinder-bin",
    )
    ctx = _make_ctx("example.com", max_hosts=3)

    result = await plugin.execute(ctx)

    assert result.error is None
    # root_domain is ALWAYS index 0, followed by lexicographically sorted capped subs up to 3.
    assert ctx.discovered_hosts == ["example.com", "api.example.com", "blog.example.com"]
    assert {a.value for a in result.assets} == {"api.example.com", "blog.example.com"}
    assert all(a.asset_type == "subdomain" for a in result.assets)
    # Info finding emitted because wildcard was pruned and max_hosts cap was hit.
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "recon_subdomain_cap_reached"
    assert result.findings[0].severity == "info"


async def test_subfinder_plugin_merges_cli_jsonl_with_ct_logs() -> None:
    jsonl_bytes = (
        b'{"host":"admin.example.com"}\n'
        b'{"host":"evil-out-of-scope.net"}\n'
        b"not-valid-json-line\n"
    )

    async def _fake_runner(
        argv: Sequence[str],
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> SubprocessResult:
        assert "-d" in argv
        assert "example.com" in argv
        assert timeout_seconds == 30.0
        assert max_output_bytes == 10_485_760
        return SubprocessResult(
            argv=tuple(argv),
            returncode=0,
            stdout=jsonl_bytes,
            stderr=b"",
            duration_ms=15,
        )

    plugin = SubfinderPlugin(
        ct_client=_StubCtClient({"docs.example.com"}),
        wildcard_filter=WildcardFilter(resolver=_StubDnsAddressResolver({})),
        subprocess_runner=_fake_runner,
    )
    ctx = _make_ctx("example.com", max_hosts=10)
    result = await plugin.run(ctx)

    assert result.error is None
    assert ctx.discovered_hosts == ["example.com", "admin.example.com", "docs.example.com"]
    assert result.findings == ()


async def test_crt_sh_client_fails_open_on_timeout_and_http_503_and_skips_internal() -> None:
    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("crt.sh timed out")

    def _err_503_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {"name_value": "api.example.com\n*.cdn.example.com"},
                {"name_value": "other.invalid"},
            ],
        )

    c_timeout = CrtShCtClient(transport=httpx.MockTransport(_timeout_handler))
    assert await c_timeout.fetch_subdomains("example.com") == set()

    c_503 = CrtShCtClient(transport=httpx.MockTransport(_err_503_handler))
    assert await c_503.fetch_subdomains("example.com") == set()

    c_ok = CrtShCtClient(transport=httpx.MockTransport(_ok_handler))
    assert await c_ok.fetch_subdomains("example.com") == {
        "api.example.com",
        "*.cdn.example.com",
        "other.invalid",
    }
    # Single-label & internal hostnames skip external CT lookup completely.
    assert await c_ok.fetch_subdomains("mock-target") == set()
    assert await c_ok.fetch_subdomains("db.internal") == set()


async def test_subfinder_skips_mock_target_without_calling_ct_client() -> None:
    ct_stub = _StubCtClient({"should-not-appear.mock-target"})
    plugin = SubfinderPlugin(ct_client=ct_stub)
    ctx = _make_ctx(
        "mock-target",
        allow_mock_hosts=frozenset({"mock-target"}),
        env="development",
    )

    result = await plugin.run(ctx)
    assert result.error is None
    assert ct_stub.called_domains == []
    assert ctx.discovered_hosts == ["mock-target"]
    assert result.findings == ()


# ===========================================================================
# 3. EmailSecurityPlugin (RFC 7208 SPF, RFC 7489 DMARC, DKIM, MTA-STS, CAA)
# ===========================================================================


def test_count_spf_dns_lookups_follows_rfc7208_rules() -> None:
    assert count_spf_dns_lookups("v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all") == 0
    assert (
        count_spf_dns_lookups(
            "v=spf1 include:a.com include:b.com a mx ptr exists:c.com redirect=d.com -all"
        )
        == 7
    )
    eleven = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " -all"
    assert count_spf_dns_lookups(eleven) == 11


async def test_email_security_flags_multiple_spf_records_as_high() -> None:
    resolver = _StubEmailResolver(
        mx={"corp.example.com": ["10 mail.corp.example.com."]},
        txt={
            "corp.example.com": [
                "v=spf1 include:_spf.google.com -all",
                "v=spf1 include:spf.sendgrid.net -all",
            ],
            "_dmarc.corp.example.com": ["v=DMARC1; p=reject; pct=100"],
            "google._domainkey.corp.example.com": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"],
            "_mta-sts.corp.example.com": ["v=STSv1; id=20260101"],
        },
        caa={"corp.example.com": ['0 issue "letsencrypt.org"']},
    )
    res = await EmailSecurityPlugin(resolver=resolver).run(_make_ctx("corp.example.com"))
    by_check = {f.check_id: f for f in res.findings}
    assert "email_spf_multiple_records" in by_check
    assert by_check["email_spf_multiple_records"].severity == "high"
    assert by_check["email_spf_multiple_records"].cwe_id == "CWE-290"


async def test_email_security_flags_plus_all_and_lookup_limit_exceeded() -> None:
    eleven_includes = " ".join(f"include:m{i}.example.com" for i in range(11))
    resolver = _StubEmailResolver(
        mx={"corp.example.com": ["10 mail.corp.example.com."]},
        txt={
            "corp.example.com": [f"v=spf1 {eleven_includes} +all"],
            "_dmarc.corp.example.com": ["v=DMARC1; p=reject"],
            "selector1._domainkey.corp.example.com": ["v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"],
            "_mta-sts.corp.example.com": ["v=STSv1; id=1"],
        },
        caa={"corp.example.com": ['0 issue "digicert.com"']},
    )
    res = await EmailSecurityPlugin(resolver=resolver).run(_make_ctx("corp.example.com"))
    by_check = {f.check_id: f for f in res.findings}
    assert by_check["email_spf_permissive_all"].severity == "high"
    assert by_check["email_spf_lookup_limit_exceeded"].severity == "medium"
    assert "email_spf_weak_all" not in by_check


@pytest.mark.parametrize(
    "weak_spf",
    [
        "v=spf1 include:_spf.google.com ?all",
        "v=spf1 include:_spf.google.com",
    ],
)
async def test_email_security_flags_weak_or_missing_spf_all(weak_spf: str) -> None:
    resolver = _StubEmailResolver(
        mx={"corp.example.com": ["10 mx.corp.example.com."]},
        txt={
            "corp.example.com": [weak_spf],
            "_dmarc.corp.example.com": ["v=DMARC1; p=reject"],
            "google._domainkey.corp.example.com": ["v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"],
            "_mta-sts.corp.example.com": ["v=STSv1; id=1"],
        },
        caa={"corp.example.com": ['0 issue "letsencrypt.org"']},
    )
    res = await EmailSecurityPlugin(resolver=resolver).run(_make_ctx("corp.example.com"))
    by_check = {f.check_id: f for f in res.findings}
    assert set(by_check.keys()) == {"email_spf_weak_all"}
    assert by_check["email_spf_weak_all"].severity == "medium"


@pytest.mark.parametrize(
    ("dmarc_txt", "expected_check", "expected_sev"),
    [
        ([], "email_dmarc_missing", "medium"),
        (["v=DMARC1; p=none"], "email_dmarc_none_no_reporting", "medium"),
        (
            ["v=DMARC1; p=none; rua=mailto:dmarc@corp.example.com"],
            "email_dmarc_monitoring_only",
            "low",
        ),
        (["v=DMARC1; p=reject; pct=50"], "email_dmarc_partial_pct", "low"),
        (["v=DMARC1; p=quarantine; pct=25"], "email_dmarc_partial_pct", "low"),
        (["v=DMARC1; p=reject"], None, None),
        (["v=DMARC1; p=quarantine; pct=100"], None, None),
    ],
)
async def test_email_security_dmarc_policy_variants(
    dmarc_txt: list[str],
    expected_check: str | None,
    expected_sev: str | None,
) -> None:
    resolver = _StubEmailResolver(
        mx={"corp.example.com": ["10 mx.corp.example.com."]},
        txt={
            "corp.example.com": ["v=spf1 include:_spf.google.com -all"],
            "_dmarc.corp.example.com": dmarc_txt,
            "google._domainkey.corp.example.com": ["v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"],
            "_mta-sts.corp.example.com": ["v=STSv1; id=1"],
        },
        caa={"corp.example.com": ['0 issue "letsencrypt.org"']},
    )
    res = await EmailSecurityPlugin(resolver=resolver).run(_make_ctx("corp.example.com"))
    by_check = {f.check_id: f for f in res.findings}
    if expected_check is None:
        assert by_check == {}
    else:
        assert set(by_check.keys()) == {expected_check}
        assert by_check[expected_check].severity == expected_sev


async def test_email_security_flags_missing_spf_dkim_mta_sts_and_caa() -> None:
    resolver = _StubEmailResolver(
        mx={"corp.example.com": ["10 mx.corp.example.com."]},
        txt={
            "corp.example.com": [],
            "_dmarc.corp.example.com": ["v=DMARC1; p=reject"],
        },
        caa={"corp.example.com": []},
    )
    res = await EmailSecurityPlugin(resolver=resolver).run(_make_ctx("corp.example.com"))
    by_check = {f.check_id: f for f in res.findings}
    assert set(by_check.keys()) == {
        "email_spf_missing",
        "email_dkim_no_common_selector",
        "email_mta_sts_missing",
        "dns_caa_missing",
    }
    assert by_check["email_spf_missing"].severity == "medium"
    assert by_check["email_dkim_no_common_selector"].severity == "info"
    assert by_check["email_mta_sts_missing"].severity == "info"
    assert by_check["dns_caa_missing"].severity == "low"


async def test_email_security_hardened_domain_and_mock_target_emit_zero_findings() -> None:
    hardened_resolver = _StubEmailResolver(
        mx={"secure.example.com": ["10 mx.secure.example.com."]},
        txt={
            "secure.example.com": ["v=spf1 include:_spf.google.com ip4:93.184.216.34 -all"],
            "_dmarc.secure.example.com": [
                "v=DMARC1; p=reject; rua=mailto:dmarc@secure.example.com; pct=100"
            ],
            "google._domainkey.secure.example.com": [
                "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"
            ],
            "_mta-sts.secure.example.com": ["v=STSv1; id=20261230"],
        },
        caa={"secure.example.com": ['0 issue "letsencrypt.org"']},
    )
    hardened = await EmailSecurityPlugin(resolver=hardened_resolver).run(
        _make_ctx("secure.example.com")
    )
    assert hardened.error is None
    assert hardened.findings == ()

    # Single-label mock-target skips cleanly without DNS queries.
    mock_res = await EmailSecurityPlugin(resolver=_StubEmailResolver()).run(
        _make_ctx(
            "mock-target",
            allow_mock_hosts=frozenset({"mock-target"}),
            env="development",
        )
    )
    assert mock_res.error is None
    assert mock_res.findings == ()


# ===========================================================================
# 4. TechFingerprintPlugin & End-to-End AI Stack Propagation Tests
# ===========================================================================


@pytest.mark.parametrize(
    ("headers", "html", "expected_tags"),
    [
        ({"Server": "nginx/1.25.3"}, "", {"nginx"}),
        ({"Server": "cloudflare", "CF-Ray": "8a123456-EBL"}, "", {"cloudflare"}),
        ({"X-Powered-By": "Next.js", "X-Vercel-Id": "iad1::abc"}, "", {"nextjs", "vercel"}),
        (
            {"Server": "Apache/2.4.57"},
            '<link href="/wp-content/themes/x/style.css">',
            {"apache", "wordpress"},
        ),
        (
            {"Set-Cookie": "laravel_session=abc; Path=/; HttpOnly", "X-Powered-By": "PHP/8.2.1"},
            "",
            {"laravel", "php"},
        ),
        ({"X-Powered-By": "FastAPI"}, "", {"fastapi"}),
        ({"X-Powered-By": "Express", "Server": "Caddy"}, "", {"caddy", "express"}),
        (
            {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319"},
            "",
            {"aspnet", "iis"},
        ),
        (
            {"X-Amz-Cf-Id": "cf-xyz", "X-Nf-Request-Id": "nf-123"},
            '<script src="/_nuxt/app.js"></script>',
            {"cloudfront", "netlify", "nuxt"},
        ),
        (
            {"Set-Cookie": "csrftoken=xyz; Path=/", "X-Shopify-Stage": "production"},
            '<input name="csrfmiddlewaretoken" value="1">',
            {"django", "shopify"},
        ),
    ],
)
def test_fingerprint_http_response_detects_all_canonical_stacks(
    headers: Mapping[str, str],
    html: str,
    expected_tags: set[str],
) -> None:
    res = fingerprint_http_response(headers, html)
    assert expected_tags.issubset(set(res.tech_stack))


@pytest.mark.parametrize(
    "clean_headers",
    [
        (("Server", "cloudflare"),),
        (("Server", "nginx"),),
        (("Server", "Vercel"),),
        (("X-Powered-By", "Express"),),
    ],
)
async def test_tech_fingerprint_bare_product_names_emit_zero_version_findings(
    clean_headers: tuple[tuple[str, str], ...],
) -> None:
    client = _StubTechProbeClient(
        TechProbeResponse(
            status_code=200,
            headers=clean_headers,
            body_text="<html>ok</html>",
            url="https://clean.example.com/",
        )
    )
    ctx = _make_ctx("clean.example.com")
    result = await TechFingerprintPlugin(client=client, emit_version_disclosure=True).run(ctx)

    assert result.error is None
    assert result.findings == ()


@pytest.mark.parametrize(
    "leaky_headers",
    [
        (("Server", "nginx/1.18.0"),),
        (("X-Powered-By", "PHP/7.4.33"),),
        (("X-AspNet-Version", "4.0.30319"),),
    ],
)
async def test_tech_fingerprint_explicit_versions_emit_low_disclosure_finding(
    leaky_headers: tuple[tuple[str, str], ...],
) -> None:
    client = _StubTechProbeClient(
        TechProbeResponse(
            status_code=200,
            headers=leaky_headers,
            body_text="<html>ok</html>",
            url="https://leaky.example.com/",
        )
    )
    ctx = _make_ctx("leaky.example.com")
    result = await TechFingerprintPlugin(client=client, emit_version_disclosure=True).run(ctx)

    assert result.error is None
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "tech_version_disclosure"
    assert result.findings[0].severity == "low"
    assert result.findings[0].cwe_id == "CWE-200"


async def test_e2e_tech_stack_propagates_to_assets_and_ai_triage_cache_key(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """TechFingerprintPlugin -> ctx.tech_stack_map -> assets.tech_stack -> AITriageInput."""
    settings = get_worker_settings()
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)

    async with session_factory() as session:
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": org_id, "name": "Stack Prop Org", "slug": f"stack-{org_id.hex[:10]}"},
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "is_verified, verified_at, verification_expires_at) "
                "VALUES (:id, :org_id, 'mock-target', :tok, TRUE, :now, :exp)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "tok": f"secscan-verify={'8' * 64}",
                "now": now,
                "exp": now + timedelta(days=90),
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'queued')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()

    captured_inputs: list[AITriageInput] = []

    class _SpyPipeline(AITriagePipeline):
        async def triage_finding(
            self,
            session: AsyncSession,
            inp: AITriageInput,
            *,
            origin_org_id: uuid.UUID | None = None,
        ) -> AITriageResult:
            captured_inputs.append(inp)
            return build_deterministic_fallback(inp)

    stub_tech_client = _StubTechProbeClient(
        TechProbeResponse(
            status_code=200,
            headers=(
                ("Server", "nginx/1.25.0"),
                ("X-Powered-By", "Next.js"),
                ("CF-Ray", "8b999999-FRA"),
            ),
            body_text="<html><script src='/_next/static/chunk.js'></script></html>",
            url="http://mock-target:8080/",
        )
    )
    spy_pipeline = _SpyPipeline(cache=TwoTierAICache(redis_client=None), provider=None)

    try:
        outcome = await run_scan_job(
            {
                "settings": settings,
                "session_factory": session_factory,
                "ai_pipeline": spy_pipeline,
                "plugins": (
                    TechFingerprintPlugin(client=stub_tech_client, emit_version_disclosure=True),
                ),
            },
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "completed"
        assert len(captured_inputs) == 1

        # Verify AITriageInput.tech_stack received all fingerprinted tags & changes cache key!
        triaged_inp = captured_inputs[0]
        assert {"cloudflare", "nextjs", "nginx"}.issubset(set(triaged_inp.tech_stack))

        empty_stack_inp = triaged_inp.model_copy(update={"tech_stack": ()})
        assert compute_semantic_cache_key(triaged_inp) != compute_semantic_cache_key(
            empty_stack_inp
        )

        # Verify assets.tech_stack persisted in PostgreSQL.
        async with session_factory() as session:
            stored_stack = await session.scalar(
                select(assets_table.c.tech_stack).where(
                    assets_table.c.organization_id == org_id,
                    assets_table.c.domain_id == domain_id,
                    assets_table.c.asset_type == "http_service",
                )
            )
        assert isinstance(stored_stack, list)
        assert {"cloudflare", "nextjs", "nginx"}.issubset(set(stored_stack))
    finally:
        async with session_factory() as cleanup:
            await cleanup.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
            await cleanup.commit()


# ===========================================================================
# 5. Localized Fallback Templates (en/ckb/ar) & Duplicate Rule Audit
# ===========================================================================


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
@pytest.mark.parametrize(
    ("plugin_id", "check_id"),
    [
        ("email_security", "email_spf_multiple_records"),
        ("email_security", "email_spf_permissive_all"),
        ("email_security", "email_spf_lookup_limit_exceeded"),
        ("email_security", "email_spf_weak_all"),
        ("email_security", "email_spf_missing"),
        ("email_security", "email_dmarc_missing"),
        ("email_security", "email_dmarc_none_no_reporting"),
        ("email_security", "email_dmarc_monitoring_only"),
        ("email_security", "email_dmarc_partial_pct"),
        ("email_security", "email_dkim_no_common_selector"),
        ("email_security", "email_mta_sts_missing"),
        ("email_security", "dns_caa_missing"),
        ("tech_fingerprint", "tech_version_disclosure"),
        ("subfinder", "recon_subdomain_cap_reached"),
    ],
)
def test_build12_rule_ids_resolve_cleanly_in_templates_for_en_ckb_ar(
    lang: ReportLanguage,
    plugin_id: str,
    check_id: str,
) -> None:
    inp = AITriageInput(
        plugin_id=plugin_id,
        check_id=check_id,
        title=f"Finding {check_id}",
        severity="medium",
        asset_value="example.com",
        location="dns:TXT:example.com",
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


def test_registered_default_plugins_have_unique_ids_and_ordered_phases() -> None:
    plugins = build_default_plugins()
    plugin_ids = [p.plugin_id for p in plugins]
    assert len(plugin_ids) == len(set(plugin_ids))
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
    phase_map = {p.plugin_id: p.execution_phase for p in plugins}
    assert phase_map["subfinder"] == "recon"
    assert phase_map["email_security"] == "probe"
    assert phase_map["tech_fingerprint"] == "probe"
    assert phase_map["tls_deep_audit"] == "probe"
    assert phase_map["passive_http_hygiene"] == "scan"
    assert phase_map["api_security"] == "scan"
    assert phase_map["js_analyzer"] == "scan"
    assert phase_map["subdomain_takeover_risk"] == "scan"
    assert phase_map["sensitive_exposure"] == "scan"
    assert phase_map["web_app_surface"] == "scan"
