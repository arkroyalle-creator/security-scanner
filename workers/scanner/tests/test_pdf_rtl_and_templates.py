"""Build #20 tests: PDF RTL/BiDi isolation, 36 localized business risks & enriched mock-target."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx
import pytest

from scanner_worker.ai import AITriageInput, build_deterministic_fallback
from scanner_worker.ai.base import ReportLanguage
from scanner_worker.ai.templates import _LOCALIZED_BUSINESS_RISK, _TEMPLATES
from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import resolve_and_validate_host
from scanner_worker.plugins import (
    JsAnalyzerPlugin,
    TechFingerprintPlugin,
    build_default_plugins,
)
from scanner_worker.reporting import (
    DenyAllURLFetcher,
    ExecutiveReportData,
    LocalFileReportStorage,
    ReportFindingEntry,
    bidi_isolate,
    build_executive_pdf,
    render_report_html,
)

# ---------------------------------------------------------------------------
# 1. bidi_isolate XSS / SSTI Safety & Inline LTR Token Isolation
# ---------------------------------------------------------------------------


def test_bidi_isolate_escapes_html_and_wraps_ltr_tokens() -> None:
    raw = (
        "تۆکنی <script>alert(1)</script> لە هێدەری Set-Cookie و "
        "پەڕگەی /.well-known/security.txt و Content-Security-Policy "
        "لە https://app.example.com/v1 دۆزرایەوە."
    )
    rendered = str(bidi_isolate(raw))

    assert "<script>" not in rendered
    assert "</script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert '<bdi dir="ltr">Set-Cookie</bdi>' in rendered
    assert '<bdi dir="ltr">/.well-known/security.txt</bdi>' in rendered
    assert '<bdi dir="ltr">Content-Security-Policy</bdi>' in rendered
    assert '<bdi dir="ltr">https://app.example.com/v1</bdi>' in rendered


def test_bidi_isolate_handles_img_ssrf_and_well_known_without_corrupting_entities() -> None:
    raw = '<img src="http://169.254.169.254/latest/meta-data/"> & Access-Control-Allow-Origin: *'
    rendered = str(bidi_isolate(raw))

    assert "<img " not in rendered
    assert "&lt;img src=" in rendered
    assert '<bdi dir="ltr">http://169.254.169.254/latest/meta-data/</bdi>' in rendered
    assert '<bdi dir="ltr">Access-Control-Allow-Origin: *</bdi>' in rendered


# ---------------------------------------------------------------------------
# 2. Page 1 Header, RTL List CSS & Zero-Network PDF Generation (ckb & ar)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["ckb", "ar"])
def test_rtl_pdf_header_bdi_separation_logical_list_css_and_zero_fetches(
    tmp_path: Path,
    lang: Literal["ckb", "ar"],
) -> None:
    finding_input = AITriageInput(
        plugin_id="passive_http_hygiene",
        check_id="insecure_cookie_flags",
        title="Insecure Cookie Flags",
        severity="medium",
        asset_value="http://mock-target:8080",
        location="http://mock-target:8080/",
        cwe_id="CWE-614",
        report_language=lang,
    )
    triaged = build_deterministic_fallback(finding_input)

    report = ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Acme Security Demo",
        domain_hostname="mock-target",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=lang,
        security_score=64,
        severity_counts={
            "critical": 0,
            "high": 0,
            "medium": 1,
            "low": 0,
            "info": 0,
            "total": 1,
        },
        executive_overview=(
            "پشکنین لەسەر mock-target تەواو بوو و پەڕگەی /.well-known/security.txt نەبوو."
            if lang == "ckb"
            else "اكتمل الفحص على mock-target ولم يتم العثور على /.well-known/security.txt."
        ),
        findings=[
            ReportFindingEntry(
                title="Insecure Cookie Flags",
                severity="medium",
                plugin_id="passive_http_hygiene",
                target="http://mock-target:8080/",
                cwe_id="CWE-614",
                status="open",
                executive_summary=triaged.executive_summary,
                business_risk=triaged.business_risk,
                remediation_steps=triaged.remediation_steps,
                code_fix_snippet=triaged.code_fix_snippet,
                evidence={"header": "Set-Cookie: sid=[REDACTED]"},
            )
        ],
    )

    html = render_report_html(report)
    assert f'lang="{lang}" dir="rtl"' in html
    assert '<h1 class="report-title">' in html
    assert '<bdi dir="auto">Acme Security Demo</bdi>' in html
    assert '<span class="title-sep" aria-hidden="true">&mdash;</span>' in html
    assert '<bdi dir="ltr">mock-target</bdi>' in html
    assert "padding-inline-start: 22px;" in html
    assert "list-style-position: outside;" in html
    assert "margin-inline: 0.4em;" in html
    assert '<bdi dir="ltr">Set-Cookie</bdi>' in html
    assert '<bdi dir="ltr">/.well-known/security.txt</bdi>' in html

    fetcher = DenyAllURLFetcher()
    built = build_executive_pdf(
        report,
        storage=LocalFileReportStorage(tmp_path),
        url_fetcher=fetcher,
    )
    assert built.pdf_bytes.startswith(b"%PDF-")
    assert built.file_size_bytes > 1000
    assert fetcher.fetch_attempt_count == 0
    assert built.blocked_fetch_attempts == 0


# ---------------------------------------------------------------------------
# 3. Check-Specific Severity-Calibrated business_risk Across All 36 Checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_all_53_registered_checks_have_non_empty_check_specific_business_risk(
    lang: ReportLanguage,
) -> None:
    plugin_ids = {p.plugin_id for p in build_default_plugins()}
    registered_keys = [
        (pid, cid) for (pid, cid) in _TEMPLATES if pid in plugin_ids
    ]
    assert len(registered_keys) == 53

    for pid, cid in registered_keys:
        if lang in ("ckb", "ar"):
            assert (pid, cid) in _LOCALIZED_BUSINESS_RISK, (
                f"Missing localized business_risk entry for {(pid, cid)}"
            )
            assert lang in _LOCALIZED_BUSINESS_RISK[(pid, cid)]

        inp = AITriageInput(
            plugin_id=pid,
            check_id=cid,
            title=cid,
            severity="info" if cid == "missing_security_txt" else "medium",
            asset_value="https://example.com",
            location="https://example.com/",
            report_language=lang,
        )
        res = build_deterministic_fallback(inp)
        assert len(res.business_risk.strip()) >= 20


@pytest.mark.parametrize(
    ("lang", "forbidden_phrase"),
    [
        ("en", "unauthorized access"),
        ("ckb", "دەستگەیشتنی بێ مۆڵەت"),
        ("ar", "الوصول غير المصرح"),
    ],
)
def test_missing_security_txt_info_never_claims_unauthorized_access(
    lang: ReportLanguage,
    forbidden_phrase: str,
) -> None:
    inp = AITriageInput(
        plugin_id="passive_http_hygiene",
        check_id="missing_security_txt",
        title="Missing security.txt",
        severity="info",
        asset_value="https://example.com",
        location="https://example.com/.well-known/security.txt",
        report_language=lang,
    )
    res = build_deterministic_fallback(inp)
    assert forbidden_phrase not in res.business_risk.lower()


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_key_checks_produce_distinct_business_risk_strings(lang: ReportLanguage) -> None:
    targets = (
        ("api_security", "exposed_openapi_spec", "medium"),
        ("passive_http_hygiene", "missing_csp", "medium"),
        ("passive_http_hygiene", "insecure_cookie_flags", "medium"),
        ("passive_http_hygiene", "server_version_disclosure", "low"),
        ("tech_fingerprint", "tech_version_disclosure", "low"),
        ("passive_http_hygiene", "missing_security_txt", "info"),
    )
    risks: list[str] = []
    for pid, cid, sev in targets:
        res = build_deterministic_fallback(
            AITriageInput(
                plugin_id=pid,
                check_id=cid,
                title=cid,
                severity=sev,  # type: ignore[arg-type]
                asset_value="https://example.com",
                location="https://example.com/",
                report_language=lang,
            )
        )
        risks.append(res.business_risk)

    assert len(set(risks)) == len(targets), (
        f"Expected {len(targets)} distinct business_risk texts for lang={lang}"
    )


# ---------------------------------------------------------------------------
# 4. Enriched mock-target Routes, TechFingerprint & JsAnalyzer Live E2E
# ---------------------------------------------------------------------------


async def test_mock_target_serves_enriched_routes_and_exercises_tech_and_js_plugins() -> None:
    async with httpx.AsyncClient(timeout=5.0) as client:
        r_root = await client.get("http://mock-target:8080/")
        r_openapi = await client.get("http://mock-target:8080/openapi.json")
        r_js = await client.get("http://mock-target:8080/static/app.js")
        r_map = await client.get("http://mock-target:8080/static/app.js.map")

    assert r_root.status_code == 200
    assert "<title>Acme Security Demo Portal</title>" in r_root.text
    assert '<script src="/static/app.js"></script>' in r_root.text
    assert r_root.headers.get("server") == "MockServer/1.0"
    assert r_root.headers.get("x-powered-by") == "MockFramework/1.0"
    assert r_root.headers.get("access-control-allow-origin") == "*"
    assert "sid=" in (r_root.headers.get("set-cookie") or "")

    assert r_openapi.status_code == 200
    assert r_openapi.json()["openapi"] == "3.1.0"

    assert r_js.status_code == 200
    assert "application/javascript" in (r_js.headers.get("content-type") or "")
    assert "//# sourceMappingURL=app.js.map" in r_js.text
    assert "/api/v1/internal/status" in r_js.text
    assert "/api/v1/reports/export" in r_js.text

    assert r_map.status_code == 200
    parsed_map = json.loads(r_map.text)
    assert parsed_map["version"] == 3
    assert parsed_map["sources"] == ["src/dashboard.ts"]

    resolved_ips = await resolve_and_validate_host(
        "mock-target",
        allow_mock_hosts=frozenset({"mock-target"}),
        env="development",
    )
    ctx = PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname="mock-target",
        resolved_ips=tuple(resolved_ips),
        scheme="http",
        port=8080,
        allow_mock_hosts=frozenset({"mock-target"}),
        env="development",
        discovered_hosts=["mock-target"],
        tech_stack_map={},
    )

    tech_res = await TechFingerprintPlugin().run(ctx)
    assert tech_res.error is None
    assert len(tech_res.assets) == 1
    assert tech_res.assets[0].http_status == 200
    assert tech_res.assets[0].page_title == "Acme Security Demo Portal"
    assert "nextjs" in tech_res.assets[0].tech_stack
    assert "nextjs" in ctx.tech_stack_map["mock-target"]

    js_res = await JsAnalyzerPlugin().run(ctx)
    assert js_res.error is None
    js_check_ids = {f.check_id for f in js_res.findings}
    assert "js_sourcemap_exposed" in js_check_ids
    assert "js_internal_endpoints_discovered" in js_check_ids
    assert "js_exposed_secret" not in js_check_ids

    endpoint_finding = next(
        f for f in js_res.findings if f.check_id == "js_internal_endpoints_discovered"
    )
    discovered_paths = endpoint_finding.evidence.get("endpoints", [])
    assert "/api/v1/internal/status" in discovered_paths
    assert "/api/v1/reports/export" in discovered_paths


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_executive_pdf_ol_indentation_and_en_ckb_ar_zero_network_render(
    tmp_path: Path,
    lang: ReportLanguage,
) -> None:
    """Verify <ol> logical indentation CSS & zero-network PDF output in en, ckb, and ar."""
    template_path = (
        Path(__file__).resolve().parents[1]
        / "scanner_worker"
        / "reporting"
        / "templates"
        / "executive_report.html"
    )
    raw_template = template_path.read_text(encoding="utf-8")
    assert "padding-inline-start: 22px;" in raw_template
    assert "list-style-position: outside;" in raw_template
    assert "|safe" not in raw_template
    assert "http://" not in raw_template
    assert "https://" not in raw_template

    triaged = build_deterministic_fallback(
        AITriageInput(
            plugin_id="web_app_surface",
            check_id="OPEN_DIRECTORY_LISTING_EXPOSED",
            title="Open Directory Listing Exposed (/ftp/)",
            severity="high",
            asset_value="http://mock-target:8080",
            location="http://mock-target:8080/ftp/",
            cwe_id="CWE-548",
            report_language=lang,
        )
    )
    report = ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Acme Security Demo",
        domain_hostname="mock-target",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=lang,
        security_score=72,
        severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "total": 1},
        executive_overview="Executive security posture summary.",
        findings=[
            ReportFindingEntry(
                title="Open Directory Listing Exposed (/ftp/)",
                severity="high",
                plugin_id="web_app_surface",
                target="http://mock-target:8080/ftp/",
                cwe_id="CWE-548",
                status="open",
                executive_summary=triaged.executive_summary,
                business_risk=triaged.business_risk,
                remediation_steps=triaged.remediation_steps,
                code_fix_snippet=triaged.code_fix_snippet,
                evidence={"path": "/ftp/", "listed_entry_count": 3},
            )
        ],
    )

    fetcher = DenyAllURLFetcher()
    built = build_executive_pdf(
        report,
        storage=LocalFileReportStorage(tmp_path),
        url_fetcher=fetcher,
    )
    assert built.pdf_bytes.startswith(b"%PDF-")
    assert built.file_size_bytes > 1000
    assert fetcher.fetch_attempt_count == 0
    assert built.blocked_fetch_attempts == 0
