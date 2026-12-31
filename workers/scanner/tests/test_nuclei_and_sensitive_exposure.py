"""Build #26 test suite: hardened Safe-Nuclei (§5.3), SensitiveExposurePlugin & templates."""

import json
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path

import httpx
import pytest
import yaml

from scanner_worker.ai.base import AITriageInput, ReportLanguage
from scanner_worker.ai.templates import (
    _LOCALIZED_BUSINESS_RISK,
    _LOCALIZED_CHECK_TITLES,
    _TEMPLATES,
    build_deterministic_fallback,
)
from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import (
    AdaptiveWafRateLimiter,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
)
from scanner_worker.plugins import (
    FORBIDDEN_NUCLEI_TAGS,
    ExposureFetchResponse,
    HttpxExposureFetcher,
    NucleiPlugin,
    NucleiSafePlugin,
    SensitiveExposurePlugin,
    build_default_plugins,
    parse_nuclei_jsonl,
    resolve_default_nuclei_config,
    validate_safe_nuclei_config,
)
from scanner_worker.plugins.nuclei_plugin import (
    MAX_NUCLEI_OUTPUT_BYTES,
    MAX_NUCLEI_TIMEOUT_SECONDS,
)
from scanner_worker.plugins.sensitive_exposure_plugin import MAX_EXPOSURE_BODY_BYTES


def _make_ctx(
    hostname: str = "app.example.com",
    *,
    resolved_ips: tuple[str, ...] = ("93.184.216.34",),
    scheme: str = "https",
    port: int = 443,
    discovered_hosts: list[str] | None = None,
    rate_limiter: AdaptiveWafRateLimiter | None = None,
    timeout_seconds: float = 30.0,
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=resolved_ips,
        scheme="http" if scheme == "http" else "https",
        port=port,
        timeout_seconds=timeout_seconds,
        discovered_hosts=discovered_hosts if discovered_hosts is not None else [],
        rate_limiter=rate_limiter,
    )


class _StubExposureFetcher:
    def __init__(
        self,
        responses: Mapping[str, ExposureFetchResponse],
        *,
        default_response: ExposureFetchResponse | None = None,
    ) -> None:
        self._responses = dict(responses)
        self._default_response = default_response
        self.requested_urls: list[str] = []

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
        timeout_seconds: float = 8.0,
    ) -> ExposureFetchResponse:
        self.requested_urls.append(url)
        if url in self._responses:
            return self._responses[url]
        if "/__secscan_soft404_" in url and "__SOFT404__" in self._responses:
            return self._responses["__SOFT404__"]
        if self._default_response is not None:
            return ExposureFetchResponse(
                status_code=self._default_response.status_code,
                headers=self._default_response.headers,
                body=self._default_response.body,
                truncated=self._default_response.truncated,
                url=url,
            )
        return ExposureFetchResponse(
            status_code=404,
            headers=(("Content-Type", "text/plain"),),
            body=b"Not Found",
            truncated=False,
            url=url,
        )


class _StubHostResolver:
    def __init__(self, mapping: Mapping[str, list[str]]) -> None:
        self._mapping = {k.lower(): list(v) for k, v in mapping.items()}

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._mapping.get(hostname.lower(), []))


class _ChunkedStream(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, count: int) -> None:
        self._chunk = chunk
        self._count = count
        self.chunks_yielded = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            self.chunks_yielded += 1
            yield self._chunk

    async def aclose(self) -> None:
        return None


def _base_valid_nuclei_cfg() -> dict[str, object]:
    return {
        "tags": ["misconfig", "exposure", "ssl", "dns", "headers", "tech", "cve"],
        "exclude-tags": sorted(FORBIDDEN_NUCLEI_TAGS),
        "severity": ["critical", "high", "medium", "low", "info"],
        "rate-limit": 15,
        "concurrency": 5,
        "timeout": 8,
        "retries": 1,
        "follow-redirects": False,
        "max-response-size": 2_097_152,
        "disable-update-check": True,
        "header": ["User-Agent: SecScanBot/1.0 (+https://secscan.ai/responsible-scanning)"],
    }


# ---------------------------------------------------------------------------
# Workstream A: Safe-Nuclei Policy Validator, Runner & Hardened JSONL Parser
# ---------------------------------------------------------------------------


def test_validate_safe_nuclei_config_passes_on_canonical_repo_file() -> None:
    cfg_path = resolve_default_nuclei_config()
    parsed = validate_safe_nuclei_config(cfg_path)

    assert parsed["follow-redirects"] is False
    assert parsed["rate-limit"] == 15
    assert parsed["max-response-size"] == 2_097_152
    assert parsed["disable-update-check"] is True
    assert set(FORBIDDEN_NUCLEI_TAGS).issubset(set(parsed["exclude-tags"]))
    assert any("SecScanBot/1.0" in str(h) for h in parsed["header"])


@pytest.mark.parametrize(
    ("mutator_label", "mutation"),
    [
        ("intrusive_tag_sqli_in_tags", lambda c: c["tags"].append("sqli")),
        ("intrusive_tag_dos_in_tags", lambda c: c["tags"].append("dos")),
        ("intrusive_tag_rce_in_tags", lambda c: c["tags"].append("rce")),
        ("missing_sqli_exclusion", lambda c: c["exclude-tags"].remove("sqli")),
        ("missing_dos_exclusion", lambda c: c["exclude-tags"].remove("dos")),
        (
            "missing_takeover_active_exclusion",
            lambda c: c["exclude-tags"].remove("takeover-active"),
        ),
        ("follow_redirects_enabled", lambda c: c.__setitem__("follow-redirects", True)),
        ("rate_limit_too_high", lambda c: c.__setitem__("rate-limit", 50)),
        ("rate_limit_bool_smuggling", lambda c: c.__setitem__("rate-limit", True)),
        ("max_response_size_too_high", lambda c: c.__setitem__("max-response-size", 5_000_000)),
        ("empty_tags", lambda c: c.__setitem__("tags", [])),
    ],
)
def test_validate_safe_nuclei_config_fails_closed_on_policy_violations(
    tmp_path: Path,
    mutator_label: str,
    mutation: object,
) -> None:
    cfg = _base_valid_nuclei_cfg()
    assert callable(mutation)
    mutation(cfg)

    bad_path = tmp_path / f"{mutator_label}.yaml"
    bad_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    with pytest.raises(ValueError):
        validate_safe_nuclei_config(bad_path)


def test_validate_safe_nuclei_config_rejects_missing_or_invalid_yaml(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        validate_safe_nuclei_config(tmp_path / "nonexistent.yaml")

    bad_yaml = tmp_path / "corrupt.yaml"
    bad_yaml.write_text("tags: [unclosed\n", encoding="utf-8")
    with pytest.raises(ValueError, match="parse"):
        validate_safe_nuclei_config(bad_yaml)

    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        validate_safe_nuclei_config(list_yaml)


def test_parse_nuclei_jsonl_redacts_secrets_omits_curl_and_deduplicates() -> None:
    syn_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    syn_stripe = "sk_" + "live_" + "51H9xyzAbCdEfGhIjKlMnOpQrSt"
    syn_gh = "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"

    rec_1 = {
        "template-id": "cve-2024-99999",
        "info": {
            "name": "Example Misconfiguration",
            "severity": "CRITICAL",
            "classification": {
                "cve-id": ["CVE-2024-99999"],
                "cwe-id": ["CWE-200"],
                "cvss-score": 9.1,
            },
            "remediation": "Restrict endpoint immediately.",
        },
        "matched-at": "https://app.example.com:443/debug",
        "matcher-name": "body-word",
        "extracted-results": [f"aws={syn_aws}", f"stripe={syn_stripe}"],
        "curl-command": f"curl -H 'Authorization: Bearer {syn_gh}' https://app.example.com/debug",
        "response": f"HTTP/1.1 200 OK\r\nX-Secret: {syn_gh}\r\n",
    }
    # Duplicate rule_id + same normalized target (default :443 stripped)
    rec_1_dup = {
        **rec_1,
        "matched-at": "https://app.example.com/debug",
    }
    raw = (
        f"{json.dumps(rec_1)}\n"
        "not-json-garbage{{{\n"
        "12345\n"
        f"{json.dumps(rec_1_dup)}\n"
    ).encode()

    findings = parse_nuclei_jsonl(raw, asset_value="https://app.example.com")
    assert len(findings) == 1

    f = findings[0]
    assert f.plugin_id == "nuclei_safe"
    assert f.rule_id == "cve-2024-99999"
    assert f.severity == "critical"
    assert f.cwe_id == "CWE-200"
    assert f.raw_evidence["cve_ids"] == ["CVE-2024-99999"]
    assert "curl-command" not in f.raw_evidence
    assert "response" not in f.raw_evidence

    serialized = json.dumps(f.raw_evidence)
    assert syn_aws not in serialized
    assert syn_stripe not in serialized
    assert syn_gh not in serialized
    assert "[REDACTED_AWS_KEY]" in serialized
    assert "[REDACTED_STRIPE_KEY]" in serialized


async def test_nuclei_plugin_skips_cleanly_when_binary_missing_or_disabled() -> None:
    assert NucleiPlugin is NucleiSafePlugin

    missing = NucleiPlugin(binary="definitely-missing-nuclei-bin-999")
    res_missing = await missing.run(_make_ctx())
    assert res_missing.status == "skipped_binary_unavailable"
    assert res_missing.error is None
    assert res_missing.findings == ()

    disabled = NucleiPlugin(binary="/usr/local/bin/nuclei", enabled=False)
    res_disabled = await disabled.run(_make_ctx())
    assert res_disabled.status == "skipped"
    assert res_disabled.error is None
    assert res_disabled.findings == ()


async def test_nuclei_plugin_fails_closed_before_spawn_on_bad_config_or_ssrf(
    tmp_path: Path,
) -> None:
    invoked = False

    async def _never_called(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        nonlocal invoked
        invoked = True
        return SubprocessResult(
            argv=tuple(argv), returncode=0, stdout=b"", stderr=b"", duration_ms=1
        )

    bad_cfg = _base_valid_nuclei_cfg()
    bad_cfg["follow-redirects"] = True
    bad_path = tmp_path / "unsafe.yaml"
    bad_path.write_text(yaml.safe_dump(bad_cfg), encoding="utf-8")

    plugin_bad_cfg = NucleiPlugin(
        binary="/usr/local/bin/nuclei",
        config_path=bad_path,
        runner=_never_called,
    )
    res_cfg = await plugin_bad_cfg.run(_make_ctx())
    assert res_cfg.status == "error"
    assert res_cfg.error is not None
    assert invoked is False

    # Valid config, but SSRF-blocked IMDS IP must fail closed before spawning subprocess.
    plugin_good_cfg = NucleiPlugin(
        binary="/usr/local/bin/nuclei",
        config_path=resolve_default_nuclei_config(),
        runner=_never_called,
    )
    res_ssrf = await plugin_good_cfg.run(_make_ctx(resolved_ips=("169.254.169.254",)))
    assert res_ssrf.status == "error"
    assert res_ssrf.error is not None
    assert invoked is False


async def test_nuclei_plugin_enforces_terminator_caps_and_error_statuses() -> None:
    captured: list[tuple[tuple[str, ...], float, int]] = []

    async def _ok_runner(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        captured.append((tuple(argv), timeout_budget, max_bytes))
        return SubprocessResult(
            argv=tuple(argv), returncode=0, stdout=b"", stderr=b"", duration_ms=5
        )

    plugin = NucleiPlugin(binary="/usr/local/bin/nuclei", runner=_ok_runner)
    res = await plugin.run(_make_ctx(timeout_seconds=999.0))
    assert res.status == "ok"
    assert len(captured) == 1
    argv, budget, max_out = captured[0]
    assert argv[-1] == "--"
    assert budget == MAX_NUCLEI_TIMEOUT_SECONDS
    assert max_out == MAX_NUCLEI_OUTPUT_BYTES

    async def _timeout_runner(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        raise SubprocessTimeoutError("timed out")

    res_to = await NucleiPlugin(binary="/usr/local/bin/nuclei", runner=_timeout_runner).run(
        _make_ctx()
    )
    assert res_to.status == "timeout"
    assert res_to.error is not None

    async def _cap_runner(
        argv: Sequence[str],
        timeout_budget: float,
        max_bytes: int,
    ) -> SubprocessResult:
        raise SubprocessOutputLimitError("output limit exceeded")

    res_cap = await NucleiPlugin(binary="/usr/local/bin/nuclei", runner=_cap_runner).run(
        _make_ctx()
    )
    assert res_cap.status == "error"
    assert res_cap.error is not None


# ---------------------------------------------------------------------------
# Workstream B: Soft-404-Immune SensitiveExposurePlugin
# ---------------------------------------------------------------------------


async def test_sensitive_exposure_detects_all_6_exposures_and_redacts_dotenv_values() -> None:
    syn_aws = "AK" + "IA" + "1234567890ABCDEF"
    syn_stripe = "sk_" + "live_" + "superSecretTokenValue123456"
    syn_db_val = "UltraSecret" + "ProdValue98765!"
    syn_actuator_val = "ActuatorHidden" + "ValueXYZ999!"

    dotenv_body = (
        "# Production environment\n"
        "APP_ENV=production\n"
        f"DATABASE_URL=postgres://admin:{syn_db_val}@db.internal:5432/prod\n"
        f"AWS_ACCESS_KEY_ID={syn_aws}\n"
        f"STRIPE_SECRET_KEY={syn_stripe}\n"
    ).encode()

    actuator_body = json.dumps({
        "activeProfiles": ["production"],
        "propertySources": [
            {
                "name": "applicationConfig",
                "properties": {
                    "spring.datasource.password": {"value": syn_actuator_val},
                },
            }
        ],
    }).encode()

    pprof_body = (
        b"<html><head><title>/debug/pprof/</title></head>"
        b"<body>Types of profiles available: goroutine, heap, allocs</body></html>"
    )
    phpinfo_body = (
        b"<html><head><title>phpinfo()</title></head>"
        b"<body><h1>PHP Version 8.3.14</h1><p>Zend Engine v4.3.14</p></body></html>"
    )
    apache_body = (
        b"<html><head><title>Apache Status</title></head>"
        b"<body><h1>Apache Server Status for app.example.com</h1>"
        b"<dt>Server uptime: 4 days</dt><dt>Total accesses: 4219</dt></body></html>"
    )
    ds_store_body = b"\x00\x00\x00\x01Bud1" + b"\x00" * 64

    base = "https://app.example.com"
    fetcher = _StubExposureFetcher({
        f"{base}/.git/HEAD": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=b"ref: refs/heads/main\n",
            truncated=False,
            url=f"{base}/.git/HEAD",
        ),
        f"{base}/.env": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=dotenv_body,
            truncated=False,
            url=f"{base}/.env",
        ),
        f"{base}/actuator/env": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/json"),),
            body=actuator_body,
            truncated=False,
            url=f"{base}/actuator/env",
        ),
        f"{base}/debug/pprof/": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=pprof_body,
            truncated=False,
            url=f"{base}/debug/pprof/",
        ),
        f"{base}/phpinfo.php": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=phpinfo_body,
            truncated=False,
            url=f"{base}/phpinfo.php",
        ),
        f"{base}/server-status": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=apache_body,
            truncated=False,
            url=f"{base}/server-status",
        ),
        f"{base}/.DS_Store": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/octet-stream"),),
            body=ds_store_body,
            truncated=False,
            url=f"{base}/.DS_Store",
        ),
    })

    plugin = SensitiveExposurePlugin(fetcher=fetcher)
    assert plugin.name == "sensitive_exposure"
    assert plugin.execution_phase == "scan"
    assert plugin.requires_verified_domain is True

    result = await plugin.run(_make_ctx())
    assert result.status == "ok"
    assert result.error is None

    by_check = {f.check_id: f for f in result.findings}
    assert set(by_check.keys()) == {
        "exposed_git_metadata",
        "exposed_dotenv_file",
        "exposed_spring_actuator_or_debug",
        "exposed_phpinfo_page",
        "exposed_apache_server_status",
        "exposed_ds_store_file",
    }
    # Both /actuator/env and /debug/pprof/ emitted with distinct locations
    actuator_findings = [
        f for f in result.findings if f.check_id == "exposed_spring_actuator_or_debug"
    ]
    assert len(actuator_findings) == 2
    assert {f.location for f in actuator_findings} == {
        f"{base}/actuator/env",
        f"{base}/debug/pprof/",
    }

    # Severity & CWE assertions
    assert by_check["exposed_git_metadata"].severity == "critical"
    assert by_check["exposed_git_metadata"].cwe_id == "CWE-538"
    assert by_check["exposed_dotenv_file"].severity == "critical"
    assert by_check["exposed_dotenv_file"].cwe_id == "CWE-538"
    assert by_check["exposed_spring_actuator_or_debug"].severity == "high"
    assert by_check["exposed_spring_actuator_or_debug"].cwe_id == "CWE-215"
    assert by_check["exposed_phpinfo_page"].severity == "medium"
    assert by_check["exposed_phpinfo_page"].cwe_id == "CWE-200"
    assert by_check["exposed_apache_server_status"].severity == "medium"
    assert by_check["exposed_apache_server_status"].cwe_id == "CWE-200"
    assert by_check["exposed_ds_store_file"].severity == "low"
    assert by_check["exposed_ds_store_file"].cwe_id == "CWE-538"

    # INV-06 CRITICAL: /.env stores ONLY key names and NEVER raw values!
    dotenv_ev = by_check["exposed_dotenv_file"].raw_evidence
    assert dotenv_ev["exposed_key_names"] == [
        "APP_ENV",
        "DATABASE_URL",
        "AWS_ACCESS_KEY_ID",
        "STRIPE_SECRET_KEY",
    ]
    all_serialized = json.dumps([f.model_dump(mode="json") for f in result.findings])
    assert syn_aws not in all_serialized
    assert syn_stripe not in all_serialized
    assert syn_db_val not in all_serialized
    assert syn_actuator_val not in all_serialized


async def test_sensitive_exposure_soft404_spa_fallback_yields_zero_false_positives() -> None:
    """A SPA returning 200 OK HTML on every path must produce 0 false positives."""
    call_counter = 0

    class _SpaCatchAllFetcher:
        async def get(
            self,
            *,
            url: str,
            hostname: str,
            ip_address: str,
            max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
            timeout_seconds: float = 8.0,
        ) -> ExposureFetchResponse:
            nonlocal call_counter
            call_counter += 1
            # Simulate a Next.js/React SPA catch-all returning 200 HTML with a per-request nonce
            html = (
                "<!DOCTYPE html><html><head><title>Acme App</title>"
                f'<meta name="nonce" content="n{call_counter:04d}"></head>'
                '<body><div id="root">Welcome to Acme</div></body></html>'
            ).encode()
            return ExposureFetchResponse(
                status_code=200,
                headers=(("Content-Type", "text/html; charset=utf-8"),),
                body=html,
                truncated=False,
                url=url,
            )

    plugin = SensitiveExposurePlugin(fetcher=_SpaCatchAllFetcher())
    result = await plugin.run(_make_ctx())
    assert result.status == "ok"
    assert result.findings == ()
    assert call_counter == 10  # 1 soft-404 baseline + 9 exposure paths


async def test_sensitive_exposure_rejects_wrong_ds_store_magic_and_detects_detached_git() -> None:
    base = "https://app.example.com"
    fetcher = _StubExposureFetcher({
        f"{base}/.git/HEAD": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=b"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n",
            truncated=False,
            url=f"{base}/.git/HEAD",
        ),
        f"{base}/.DS_Store": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "application/octet-stream"),),
            body=b"NOT_A_DS_STORE_FILE_0123456789",
            truncated=False,
            url=f"{base}/.DS_Store",
        ),
    })

    result = await SensitiveExposurePlugin(fetcher=fetcher).run(_make_ctx())
    assert len(result.findings) == 1
    assert result.findings[0].check_id == "exposed_git_metadata"
    assert result.findings[0].raw_evidence["git_ref_type"] == "detached_head"


async def test_httpx_exposure_fetcher_enforces_ascii_sni_and_64kib_body_cap() -> None:
    seen_sni: list[object] = []
    stream = _ChunkedStream(b"X" * 4096, 50)  # 200 KiB total

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(request.extensions.get("sni_hostname"))
        assert request.url.host == "93.184.216.34"
        assert request.headers["Host"] == "app.example.com"
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, stream=stream)

    fetcher = HttpxExposureFetcher(transport=httpx.MockTransport(_handler))
    resp = await fetcher.get(
        url="https://app.example.com/.env",
        hostname="app.example.com",
        ip_address="93.184.216.34",
        max_bytes=MAX_EXPOSURE_BODY_BYTES,
    )
    assert seen_sni == ["app.example.com"]
    assert isinstance(seen_sni[0], str)
    assert len(resp.body) == MAX_EXPOSURE_BODY_BYTES
    assert resp.truncated is True
    # read_capped_stream reads 16 KiB chunks (4 x 4 KiB), stopping right after 1 overflow chunk.
    assert stream.chunks_yielded <= (MAX_EXPOSURE_BODY_BYTES // 4096) + 4
    assert stream.chunks_yielded < 50


async def test_sensitive_exposure_respects_scope_ssrf_and_waf_429_abort() -> None:
    # 1. Multi-host scope + SSRF filter: evil.org ignored, ssrf.app.example.com blocked.
    fetcher = _StubExposureFetcher({
        "https://api.app.example.com/.git/HEAD": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain"),),
            body=b"ref: refs/heads/release\n",
            truncated=False,
            url="https://api.app.example.com/.git/HEAD",
        ),
    })
    resolver = _StubHostResolver({
        "api.app.example.com": ["93.184.216.35"],
        "ssrf.app.example.com": ["169.254.169.254"],
    })
    plugin = SensitiveExposurePlugin(fetcher=fetcher, host_resolver=resolver)
    ctx = _make_ctx(
        discovered_hosts=["api.app.example.com", "ssrf.app.example.com", "evil.org"],
    )
    res = await plugin.run(ctx)
    assert res.status == "ok"
    assert len(res.findings) == 1
    assert res.findings[0].location == "https://api.app.example.com/.git/HEAD"
    assert all("evil.org" not in u for u in fetcher.requested_urls)
    assert all("ssrf.app.example.com" not in u for u in fetcher.requested_urls)

    # 2. Sustained HTTP 429s trigger clean throttled_aborted exit.
    class _Always429Fetcher:
        async def get(
            self,
            *,
            url: str,
            hostname: str,
            ip_address: str,
            max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
            timeout_seconds: float = 8.0,
        ) -> ExposureFetchResponse:
            return ExposureFetchResponse(
                status_code=429,
                headers=(("Retry-After", "0"),),
                body=b"Too Many Requests",
                truncated=False,
                url=url,
            )

    async def _noop_sleep(_seconds: float) -> None:
        return None

    limiter = AdaptiveWafRateLimiter(consecutive_429_threshold=2, sleeper=_noop_sleep)
    res_429 = await SensitiveExposurePlugin(fetcher=_Always429Fetcher()).run(
        _make_ctx(rate_limiter=limiter)
    )
    assert res_429.status == "throttled_aborted"
    assert res_429.error is not None


# ---------------------------------------------------------------------------
# Workstream C: Localized en / ckb / ar Templates & 9-Plugin / 47-Template Audit
# ---------------------------------------------------------------------------


_NEW_CHECK_IDS: tuple[str, ...] = (
    "exposed_git_metadata",
    "exposed_dotenv_file",
    "exposed_spring_actuator_or_debug",
    "exposed_phpinfo_page",
    "exposed_apache_server_status",
    "exposed_ds_store_file",
)


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_all_6_sensitive_exposure_templates_are_localized_and_distinct(
    lang: ReportLanguage,
) -> None:
    seen_risks: set[str] = set()
    for check_id in _NEW_CHECK_IDS:
        key = ("sensitive_exposure", check_id)
        assert key in _TEMPLATES
        if lang in ("ckb", "ar"):
            assert key in _LOCALIZED_CHECK_TITLES and lang in _LOCALIZED_CHECK_TITLES[key]
            assert key in _LOCALIZED_BUSINESS_RISK and lang in _LOCALIZED_BUSINESS_RISK[key]

        res = build_deterministic_fallback(
            AITriageInput(
                plugin_id="sensitive_exposure",
                check_id=check_id,
                title=check_id,
                severity="critical" if "git" in check_id or "dotenv" in check_id else "medium",
                asset_value="https://app.example.com",
                location="https://app.example.com/",
                report_language=lang,
            )
        )
        assert res.language == lang
        assert len(res.executive_summary) >= 30
        assert len(res.business_risk) >= 20
        assert len(res.remediation_steps) >= 3
        assert res.code_fix_snippet is not None and res.code_fix_snippet.isascii()
        seen_risks.add(res.business_risk)

    # Zero copy-paste generic business_risk across the 6 checks
    assert len(seen_risks) == 6


def test_build_26_plugin_registry_has_10_plugins_58_templates_zero_duplicates() -> None:
    plugins = build_default_plugins()
    plugin_ids = [p.plugin_id for p in plugins]
    assert len(plugins) == 10
    assert len(set(plugin_ids)) == 10
    assert "sensitive_exposure" in plugin_ids
    assert "web_app_surface" in plugin_ids

    registered_checks = [cid for (pid, cid) in _TEMPLATES if pid in set(plugin_ids)]
    assert len(registered_checks) == 53
    assert len(set(registered_checks)) == 53
    assert len(_TEMPLATES) == 58


async def test_prometheus_metrics_exposed_valid_and_html_soft404_immune() -> None:
    base = "https://app.example.com"
    tenant_label_val = "internal-" + "tenant-label-999"
    prom_body = (
        "# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n"
        "# TYPE process_cpu_seconds_total counter\n"
        f'process_cpu_seconds_total{{tenant="{tenant_label_val}"}} 42.5\n'
        "# HELP http_requests_total Total HTTP requests handled.\n"
        "# TYPE http_requests_total counter\n"
        'http_requests_total{method="GET",code="200"} 1200\n'
        "# HELP nodejs_heap_size_used_bytes Process heap size used.\n"
        "# TYPE nodejs_heap_size_used_bytes gauge\n"
        "nodejs_heap_size_used_bytes 51200000\n"
    ).encode()

    fetcher = _StubExposureFetcher({
        f"{base}/metrics": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/plain; version=0.0.4; charset=utf-8"),),
            body=prom_body,
            truncated=False,
            url=f"{base}/metrics",
        ),
        f"{base}/actuator/prometheus": ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html; charset=utf-8"),),
            body=b"<!doctype html><html><body>SPA Shell</body></html>",
            truncated=False,
            url=f"{base}/actuator/prometheus",
        ),
    })

    result = await SensitiveExposurePlugin(fetcher=fetcher).run(_make_ctx())
    assert result.status == "ok"
    prom_findings = [f for f in result.findings if f.check_id == "PROMETHEUS_METRICS_EXPOSED"]
    assert len(prom_findings) == 1
    pf = prom_findings[0]
    assert pf.severity == "medium"
    assert pf.cwe_id == "CWE-200"
    assert pf.evidence["path"] == "/metrics"
    assert pf.evidence["metric_family_count"] == 3
    assert pf.evidence["sample_metric_names"] == [
        "process_cpu_seconds_total",
        "http_requests_total",
        "nodejs_heap_size_used_bytes",
    ]
    # INV-06: raw metric label values MUST NEVER appear in evidence!
    assert tenant_label_val not in json.dumps(pf.evidence)

    # SPA soft-404 catch-all returning 200 OK HTML on /metrics emits 0 Prometheus findings
    spa_fetcher = _StubExposureFetcher(
        {},
        default_response=ExposureFetchResponse(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body=b"<!doctype html><html><body><div id='app'></div></body></html>",
            truncated=False,
            url=f"{base}/metrics",
        ),
    )
    spa_res = await SensitiveExposurePlugin(fetcher=spa_fetcher).run(_make_ctx())
    assert [f for f in spa_res.findings if f.check_id == "PROMETHEUS_METRICS_EXPOSED"] == []


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_prometheus_metrics_template_exists_in_en_ckb_ar(lang: ReportLanguage) -> None:
    res = build_deterministic_fallback(
        AITriageInput(
            plugin_id="sensitive_exposure",
            check_id="PROMETHEUS_METRICS_EXPOSED",
            title="Prometheus Metrics Exposed",
            severity="medium",
            asset_value="https://app.example.com",
            location="https://app.example.com/metrics",
            report_language=lang,
        )
    )
    assert len(res.executive_summary) >= 30
    assert len(res.business_risk) >= 20
    assert len(res.remediation_steps) >= 1
