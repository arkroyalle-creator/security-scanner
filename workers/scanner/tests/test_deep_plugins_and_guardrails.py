"""Red-team and integration tests for Build #10 guardrails, plugins, Nuclei profile, and E2E."""

import hashlib
import json
import shutil
import sys
import time
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai import AITriageInput, AITriageResult, build_deterministic_fallback
from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import PluginContext
from scanner_worker.db import (
    assets_table,
    create_worker_engine,
    create_worker_session_factory,
    findings_table,
    scan_reports_table,
)
from scanner_worker.guardrails.body_cap import read_capped_stream
from scanner_worker.guardrails.subprocess_runner import (
    InvalidSubprocessArgError,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    run_safe_subprocess,
)
from scanner_worker.plugins.api_security_plugin import (
    ApiProbeResponse,
    ApiSecurityPlugin,
    HttpxApiProbeClient,
)
from scanner_worker.plugins.nuclei_plugin import (
    NucleiSafePlugin,
    parse_nuclei_jsonl,
    resolve_default_nuclei_config,
)
from scanner_worker.plugins.wildcard_filter import WildcardFilter
from scanner_worker.worker import build_default_plugins, run_scan_job


class _StubAddressResolver:
    def __init__(self, exact: dict[str, set[str]], wildcard_ips: set[str] | None = None) -> None:
        self._exact = {k.lower(): set(v) for k, v in exact.items()}
        self._wildcard_ips = set(wildcard_ips or set())

    async def resolve_ips(self, hostname: str) -> set[str]:
        lower = hostname.lower()
        if lower in self._exact:
            return set(self._exact[lower])
        if self._wildcard_ips:
            return set(self._wildcard_ips)
        return set()


class _StubApiClient:
    def __init__(
        self,
        responses: dict[str, ApiProbeResponse],
        *,
        cors_response: ApiProbeResponse | None = None,
    ) -> None:
        self._responses = responses
        self._cors_response = cors_response

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 8.0,
    ) -> ApiProbeResponse:
        if extra_headers and "Origin" in extra_headers and self._cors_response is not None:
            return self._cors_response
        if url in self._responses:
            return self._responses[url]
        return ApiProbeResponse(
            status_code=404,
            headers=(("Content-Type", "text/plain"),),
            body=b"Not Found",
            truncated=False,
            url=url,
        )


def _make_ctx(
    hostname: str = "app.example.com",
    *,
    scheme: str = "https",
    port: int = 443,
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="http" if scheme == "http" else "https",
        port=port,
    )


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


@pytest.fixture
async def live_redis() -> AsyncIterator[Redis]:
    settings = get_worker_settings()
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        yield client
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 1. Subprocess Runner Red-Team Tests (INV-07)
# ---------------------------------------------------------------------------


async def test_run_safe_subprocess_happy_path() -> None:
    res = await run_safe_subprocess([sys.executable, "-c", "print('ok')"], timeout_seconds=5.0)
    assert res.returncode == 0
    assert res.stdout.strip() == b"ok"
    assert res.stderr == b""
    assert res.duration_ms >= 0


async def test_run_safe_subprocess_captures_stderr_and_nonzero_exit() -> None:
    res = await run_safe_subprocess(
        [sys.executable, "-c", "import sys; sys.stderr.write('warn\\n'); sys.exit(3)"],
        timeout_seconds=5.0,
    )
    assert res.returncode == 3
    assert b"warn" in res.stderr


async def test_run_safe_subprocess_timeout_kills_process_group_promptly() -> None:
    started = time.perf_counter()
    with pytest.raises(SubprocessTimeoutError):
        await run_safe_subprocess(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout_seconds=0.3,
        )
    elapsed = time.perf_counter() - started
    assert elapsed < 3.0


async def test_run_safe_subprocess_output_cap_kills_stdout_flood() -> None:
    with pytest.raises(SubprocessOutputLimitError):
        await run_safe_subprocess(
            [sys.executable, "-c", "print('A' * 500000)"],
            timeout_seconds=5.0,
            max_output_bytes=8192,
        )


async def test_run_safe_subprocess_output_cap_kills_stderr_flood() -> None:
    with pytest.raises(SubprocessOutputLimitError):
        await run_safe_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('E' * 200000)"],
            timeout_seconds=5.0,
            max_output_bytes=8192,
        )


@pytest.mark.parametrize(
    "bad_argv",
    [
        [],
        ["   "],
        [sys.executable, "-c", "print('a\x00b')"],
    ],
)
async def test_run_safe_subprocess_rejects_invalid_argv(bad_argv: list[str]) -> None:
    with pytest.raises(InvalidSubprocessArgError):
        await run_safe_subprocess(bad_argv)


# ---------------------------------------------------------------------------
# 2. Streaming Response Body Cap Red-Team Tests (INV-10)
# ---------------------------------------------------------------------------


class _ChunkedByteStream(httpx.AsyncByteStream):
    def __init__(self, chunk_size: int, chunk_count: int) -> None:
        self._chunk = b"X" * chunk_size
        self._chunk_count = chunk_count

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._chunk_count):
            yield self._chunk


async def test_read_capped_stream_truncates_5mib_response_at_64kib() -> None:
    # 5 MiB streamed in 32 KiB chunks -> capped immediately at 65,536 bytes.
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_ChunkedByteStream(32_768, 160))

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        async with client.stream("GET", "https://example.com/huge") as response:
            data, truncated = await read_capped_stream(response, max_bytes=65_536)

    assert len(data) == 65_536
    assert truncated is True


async def test_read_capped_stream_small_and_exact_responses_not_truncated() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/exact":
            return httpx.Response(200, content=b"Z" * 1024)
        return httpx.Response(200, content=b"hello world")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        async with client.stream("GET", "https://example.com/small") as resp_small:
            small_data, small_trunc = await read_capped_stream(resp_small, max_bytes=1024)
        async with client.stream("GET", "https://example.com/exact") as resp_exact:
            exact_data, exact_trunc = await read_capped_stream(resp_exact, max_bytes=1024)

    assert small_data == b"hello world"
    assert small_trunc is False
    assert len(exact_data) == 1024
    assert exact_trunc is False


async def test_read_capped_stream_rejects_negative_max_bytes() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        async with client.stream("GET", "https://example.com/") as resp:
            with pytest.raises(ValueError, match="non-negative"):
                await read_capped_stream(resp, max_bytes=-1)


# ---------------------------------------------------------------------------
# 3. Wildcard DNS Filter Tests (INV-07)
# ---------------------------------------------------------------------------


async def test_wildcard_filter_detects_wildcard_and_prunes_synthetic_subdomains() -> None:
    resolver = _StubAddressResolver(
        exact={
            "real.example.com": {"198.51.100.10"},
            "dual.example.com": {"203.0.113.50", "198.51.100.20"},
            "fake1.example.com": {"203.0.113.50"},
            "fake2.example.com": {"203.0.113.50"},
        },
        wildcard_ips={"203.0.113.50"},
    )
    wf = WildcardFilter(resolver=resolver)

    wildcard_ips = await wf.detect_wildcard_ips("example.com")
    assert wildcard_ips == frozenset({"203.0.113.50"})

    kept = await wf.filter_subdomains(
        "example.com",
        [
            "REAL.example.com.",
            "fake1.example.com",
            "fake2.example.com",
            "dual.example.com",
            "out-of-scope.other.org",
        ],
    )
    assert kept == ["dual.example.com", "real.example.com"]


async def test_wildcard_filter_keeps_all_valid_when_no_wildcard_and_enforces_cap() -> None:
    resolver = _StubAddressResolver(exact={}, wildcard_ips=set())
    wf = WildcardFilter(resolver=resolver)

    assert await wf.detect_wildcard_ips("clean.example.com") == frozenset()

    candidates = [f"sub-{i:03d}.clean.example.com" for i in range(30)]
    kept = await wf.filter_subdomains("clean.example.com", candidates, max_subdomains=10)
    assert len(kept) == 10
    assert kept == [f"sub-{i:03d}.clean.example.com" for i in range(10)]


# ---------------------------------------------------------------------------
# 4. ApiSecurityPlugin Tests (OpenAPI, .git/HEAD, .env Redaction, CORS)
# ---------------------------------------------------------------------------


async def test_api_security_detects_openapi_json_and_emits_api_endpoint_asset() -> None:
    ctx = _make_ctx()
    spec_url = "https://app.example.com/openapi.json"
    body = json.dumps({"openapi": "3.1.0", "paths": {"/users": {}, "/orders": {}}}).encode()
    client = _StubApiClient({
        spec_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "application/json"),),
            body=body,
            truncated=False,
            url=spec_url,
        )
    })

    result = await ApiSecurityPlugin(client=client).run(ctx)
    assert result.error is None
    assert len(result.assets) == 1
    assert result.assets[0].asset_type == "api_endpoint"
    assert result.assets[0].value == spec_url
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "exposed_openapi_spec"
    assert result.findings[0].severity == "medium"


async def test_api_security_falls_back_to_swagger_json_and_ignores_html_soft_404() -> None:
    ctx = _make_ctx()
    html_404 = b"<!DOCTYPE html><html><body>Not Found</body></html>"
    swagger_url = "https://app.example.com/swagger.json"
    swagger_body = json.dumps({"swagger": "2.0", "paths": {"/ping": {}}}).encode()

    client_swagger = _StubApiClient({
        "https://app.example.com/openapi.json": ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=html_404,
            truncated=False,
            url="https://app.example.com/openapi.json",
        ),
        swagger_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "application/json"),),
            body=swagger_body,
            truncated=False,
            url=swagger_url,
        ),
    })
    res_swagger = await ApiSecurityPlugin(client=client_swagger).run(ctx)
    assert [f.check_id for f in res_swagger.findings] == ["exposed_openapi_spec"]
    assert res_swagger.assets[0].value == swagger_url

    # Pure HTML soft-404 on every endpoint must yield ZERO findings.
    client_soft_404 = _StubApiClient({
        "https://app.example.com/openapi.json": ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=html_404,
            truncated=False,
            url="https://app.example.com/openapi.json",
        ),
        swagger_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=html_404,
            truncated=False,
            url=swagger_url,
        ),
        "https://app.example.com/.git/HEAD": ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=html_404,
            truncated=False,
            url="https://app.example.com/.git/HEAD",
        ),
        "https://app.example.com/.env": ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=b"<html><body>APP_ENV=prod\nDB_HOST=localhost</body></html>",
            truncated=False,
            url="https://app.example.com/.env",
        ),
    })
    res_clean = await ApiSecurityPlugin(client=client_soft_404).run(ctx)
    assert res_clean.findings == ()
    assert res_clean.assets == ()


async def test_api_security_detects_exposed_git_head_critical() -> None:
    ctx = _make_ctx()
    git_url = "https://app.example.com/.git/HEAD"
    client = _StubApiClient({
        git_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=b"ref: refs/heads/main\n",
            truncated=False,
            url=git_url,
        )
    })

    result = await ApiSecurityPlugin(client=client).run(ctx)
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "exposed_git_head"
    assert result.findings[0].severity == "critical"
    assert result.findings[0].cwe_id == "CWE-538"


async def test_api_security_detects_exposed_env_and_redacts_all_secret_values() -> None:
    ctx = _make_ctx()
    env_url = "https://app.example.com/.env"
    syn_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    syn_stripe = "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
    syn_db_val = "Super" + "SecretDbVal_99887766!"
    env_payload = (
        f"AWS_ACCESS_KEY_ID={syn_aws}\n"
        f"STRIPE_SECRET_KEY={syn_stripe}\n"
        f"DATABASE_URL=postgresql://admin:{syn_db_val}@db.internal:5432/prod\n"
    ).encode()

    client = _StubApiClient({
        env_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=env_payload,
            truncated=False,
            url=env_url,
        )
    })

    result = await ApiSecurityPlugin(client=client).run(ctx)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.check_id == "exposed_env_file"
    assert finding.severity == "critical"
    evidence_str = json.dumps(finding.evidence)
    assert "AWS_ACCESS_KEY_ID=[REDACTED]" in evidence_str
    assert "STRIPE_SECRET_KEY=[REDACTED]" in evidence_str
    assert "DATABASE_URL=[REDACTED]" in evidence_str
    # INV-06: zero raw secret values may ever appear in evidence.
    assert syn_aws not in evidence_str
    assert syn_stripe not in evidence_str
    assert syn_db_val not in evidence_str


async def test_api_security_detects_reflected_cors_only_with_credentials_true() -> None:
    ctx = _make_ctx()
    root_url = "https://app.example.com/"

    vuln_client = _StubApiClient(
        {},
        cors_response=ApiProbeResponse(
            status_code=200,
            headers=(
                ("Access-Control-Allow-Origin", "https://untrusted-origin.invalid"),
                ("Access-Control-Allow-Credentials", "true"),
            ),
            body=b"ok",
            truncated=False,
            url=root_url,
        ),
    )
    vuln_res = await ApiSecurityPlugin(client=vuln_client).run(ctx)
    assert len(vuln_res.findings) == 1
    assert vuln_res.findings[0].check_id == "cors_reflected_origin_credentials"
    assert vuln_res.findings[0].severity == "high"

    # Without Access-Control-Allow-Credentials: true -> must NOT trigger high finding.
    safe_client = _StubApiClient(
        {},
        cors_response=ApiProbeResponse(
            status_code=200,
            headers=(("Access-Control-Allow-Origin", "https://untrusted-origin.invalid"),),
            body=b"ok",
            truncated=False,
            url=root_url,
        ),
    )
    safe_res = await ApiSecurityPlugin(client=safe_client).run(ctx)
    assert safe_res.findings == ()


async def test_httpx_api_probe_client_passes_str_sni_and_caps_response_stream() -> None:
    captured: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, content=b"A" * 4096)

    client = HttpxApiProbeClient(
        transport=httpx.MockTransport(_handler),
        max_bytes=1024,
    )
    resp = await client.get(
        url="https://example.com/openapi.json",
        hostname="example.com",
        ip_address="93.184.216.34",
        timeout_seconds=3.0,
    )

    assert resp.status_code == 200
    assert len(resp.body) == 1024
    assert resp.truncated is True
    sni = captured[0].extensions.get("sni_hostname")
    assert isinstance(sni, str)
    assert not isinstance(sni, bytes)
    assert sni == "example.com"


# ---------------------------------------------------------------------------
# 5. Curated Nuclei Profile & Safe JSONL Parser Tests (§5.3)
# ---------------------------------------------------------------------------


def test_parse_nuclei_jsonl_parses_cves_cwe_redacts_secrets_and_skips_malformed() -> None:
    syn_gh = "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    line_1 = json.dumps({
        "template-id": "exposed-actuator-env",
        "info": {
            "name": "Spring Boot Actuator Env Exposure",
            "severity": "HIGH",
            "classification": {
                "cve-id": ["CVE-2024-11111"],
                "cwe-id": ["CWE-200"],
                "cvss-score": 7.5,
            },
            "remediation": "Disable public actuator endpoints.",
        },
        "matched-at": "https://app.example.com/actuator/env",
        "matcher-name": "json-body",
        "extracted-results": [f"token={syn_gh}"],
    })
    line_2 = json.dumps({
        "template-id": "custom-weird-sev",
        "info": {"name": "Weird Severity Finding", "severity": "super-critical"},
        "matched-at": "https://app.example.com/info",
    })
    raw = f"\n{line_1}\nnot valid json{{\n[]\n{line_2}\n".encode()

    findings = parse_nuclei_jsonl(raw, asset_value="https://app.example.com")
    assert len(findings) == 2

    f1, f2 = findings
    assert f1.plugin_id == "nuclei_safe"
    assert f1.check_id == "exposed-actuator-env"
    assert f1.severity == "high"
    assert f1.cwe_id == "CWE-200"
    assert f1.evidence["cve_ids"] == ["CVE-2024-11111"]
    assert syn_gh not in json.dumps(f1.evidence)
    assert "[REDACTED_GITHUB_TOKEN]" in json.dumps(f1.evidence)

    assert f2.severity == "info"


async def test_nuclei_safe_plugin_gracefully_skips_when_binary_missing() -> None:
    plugin = NucleiSafePlugin(binary="nonexistent-nuclei-binary-xyz")
    result = await plugin.run(_make_ctx())
    assert result.error is None
    assert result.status == "skipped_binary_unavailable"
    assert result.findings == ()
    assert result.assets == ()


async def test_nuclei_safe_plugin_invokes_runner_with_safe_config_flags() -> None:
    recorded_argv: list[tuple[str, ...]] = []
    sample_jsonl = (
        json.dumps({
            "template-id": "tls-version-detect",
            "info": {"name": "TLS 1.3 Detected", "severity": "info"},
            "matched-at": "https://app.example.com",
        }).encode()
        + b"\n"
    )

    async def _fake_runner(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        recorded_argv.append(tuple(argv))
        return SubprocessResult(
            argv=tuple(argv),
            returncode=0,
            stdout=sample_jsonl,
            stderr=b"",
            duration_ms=42,
        )

    cfg = resolve_default_nuclei_config()
    plugin = NucleiSafePlugin(binary="/usr/local/bin/nuclei", config_path=cfg, runner=_fake_runner)
    result = await plugin.run(_make_ctx())

    assert result.error is None
    assert len(recorded_argv) == 1
    assert recorded_argv[0] == (
        "/usr/local/bin/nuclei",
        "-config",
        str(cfg),
        "-jsonl",
        "-silent",
        "-u",
        "https://app.example.com",
        "--",
    )
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "tls-version-detect"


def test_nuclei_safe_config_yaml_exists_and_excludes_destructive_tags() -> None:
    cfg_path = resolve_default_nuclei_config()
    assert cfg_path.is_file(), f"Missing safe-config.yaml at {cfg_path}"
    content = cfg_path.read_text(encoding="utf-8")

    for forbidden_tag in (
        "dos",
        "fuzz",
        "intrusive",
        "brute-force",
        "sqli",
        "rce",
        "xss",
        "lfi",
        "ssrf",
        "takeover-active",
    ):
        assert f"- {forbidden_tag}" in content

    assert "follow-redirects: false" in content
    assert "max-response-size: 2097152" in content


# ---------------------------------------------------------------------------
# 6. Deterministic AI Templates & Live mock-target E2E Verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check_id",
    [
        "exposed_openapi_spec",
        "exposed_git_head",
        "exposed_env_file",
        "cors_reflected_origin_credentials",
    ],
)
def test_api_security_deterministic_ai_fallback_templates_valid(check_id: str) -> None:
    inp = AITriageInput(
        plugin_id="api_security",
        check_id=check_id,
        title=f"Finding {check_id}",
        severity="high",
        asset_value="https://app.example.com",
        location="https://app.example.com/openapi.json",
        evidence={"url": "https://app.example.com/openapi.json"},
    )
    triage = build_deterministic_fallback(inp)
    assert isinstance(triage, AITriageResult)
    assert triage.triage_source == "deterministic_fallback"
    assert len(triage.remediation_steps) >= 2
    assert triage.code_fix_snippet is not None


async def test_live_mock_target_e2e_discovers_openapi_asset_finding_triage_and_pdf(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    settings = get_worker_settings()
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)
    reports_base = Path(settings.reports_dir)

    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO organizations (id, name, slug, report_language) "
                "VALUES (:id, :name, :slug, 'en')"
            ),
            {"id": org_id, "name": "Build10 E2E Org", "slug": f"b10-{org_id.hex[:10]}"},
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
                "tok": f"secscan-verify={'b' * 64}",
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

    try:
        outcome = await run_scan_job(
            {
                "settings": settings,
                "session_factory": session_factory,
                "redis_client": live_redis,
                "plugins": build_default_plugins(),
            },
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "completed"

        async with session_factory() as session:
            assets = (
                await session.execute(
                    select(assets_table.c.asset_type, assets_table.c.value).where(
                        assets_table.c.organization_id == org_id,
                        assets_table.c.domain_id == domain_id,
                    )
                )
            ).all()
            asset_set = {(row.asset_type, row.value) for row in assets}
            assert ("api_endpoint", "http://mock-target:8080/openapi.json") in asset_set

            openapi_finding = (
                await session.execute(
                    select(
                        findings_table.c.plugin_id,
                        findings_table.c.severity,
                        findings_table.c.title,
                        findings_table.c.ai_triage,
                    ).where(
                        findings_table.c.organization_id == org_id,
                        findings_table.c.domain_id == domain_id,
                        findings_table.c.plugin_id == "api_security",
                    )
                )
            ).one()
            assert openapi_finding.severity == "medium"
            assert "OpenAPI" in str(openapi_finding.title)
            assert isinstance(openapi_finding.ai_triage, dict)
            validated_triage = AITriageResult.model_validate(openapi_finding.ai_triage)
            assert "OpenAPI" in validated_triage.executive_summary

            report_row = (
                await session.execute(
                    select(
                        scan_reports_table.c.storage_key,
                        scan_reports_table.c.sha256_hash,
                    ).where(
                        scan_reports_table.c.organization_id == org_id,
                        scan_reports_table.c.scan_job_id == scan_id,
                    )
                )
            ).one()

        pdf_path = reports_base / str(report_row.storage_key)
        assert pdf_path.is_file()
        pdf_bytes = pdf_path.read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")
        assert hashlib.sha256(pdf_bytes).hexdigest() == str(report_row.sha256_hash)
    finally:
        org_dir = reports_base / str(org_id)
        if org_dir.exists():
            shutil.rmtree(org_dir, ignore_errors=True)
        async with session_factory() as cleanup:
            await cleanup.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
            await cleanup.commit()


@pytest.mark.parametrize(
    ("timeout_s", "max_bytes"),
    [
        (0.0, 1024),
        (5.0, 0),
    ],
)
async def test_run_safe_subprocess_rejects_non_positive_limits(
    timeout_s: float,
    max_bytes: int,
) -> None:
    with pytest.raises(InvalidSubprocessArgError):
        await run_safe_subprocess(
            [sys.executable, "-c", "print(1)"],
            timeout_seconds=timeout_s,
            max_output_bytes=max_bytes,
        )


async def test_wildcard_filter_handles_empty_candidates_and_zero_cap() -> None:
    wf = WildcardFilter(resolver=_StubAddressResolver(exact={}))
    assert await wf.filter_subdomains("example.com", []) == []
    assert await wf.filter_subdomains("example.com", ["a.example.com"], max_subdomains=0) == []


async def test_api_security_ignores_single_env_line_and_handles_transport_errors() -> None:
    ctx = _make_ctx()
    env_url = "https://app.example.com/.env"
    client = _StubApiClient({
        env_url: ApiProbeResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=b"SINGLE_KEY=value_only\n",
            truncated=False,
            url=env_url,
        )
    })
    res_single = await ApiSecurityPlugin(client=client).run(ctx)
    assert res_single.findings == ()

    class _FailingApiClient:
        async def get(
            self,
            *,
            url: str,
            hostname: str,
            ip_address: str,
            extra_headers: Mapping[str, str] | None = None,
            timeout_seconds: float = 8.0,
        ) -> ApiProbeResponse:
            raise httpx.ConnectTimeout("timed out")

    res_err = await ApiSecurityPlugin(client=_FailingApiClient()).run(ctx)
    assert res_err.error is None
    assert res_err.findings == ()


async def test_nuclei_safe_plugin_reports_subprocess_timeout_as_plugin_error() -> None:
    async def _timeout_runner(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        raise SubprocessTimeoutError("nuclei timed out")

    plugin = NucleiSafePlugin(binary="/usr/local/bin/nuclei", runner=_timeout_runner)
    res = await plugin.run(_make_ctx())
    assert res.error is not None
    assert "SubprocessTimeoutError" in res.error
    assert res.findings == ()
