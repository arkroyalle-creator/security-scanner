"""Build #27 worker tests: INV-09-safe White-Label PDF branding & branded Resend email digests."""

import base64
import json
import struct
import uuid
import zlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    domains_table,
    notification_channels_table,
    organizations_table,
    scan_jobs_table,
    webhook_deliveries_table,
)
from scanner_worker.reporting import (
    AlertFindingSummary,
    DenyAllURLFetcher,
    EmailDigestFinding,
    ExecutiveReportData,
    LocalFileReportStorage,
    NotificationDispatcher,
    RenderContainmentViolationError,
    ReportFindingEntry,
    ScanEmailDigestInput,
    build_executive_pdf,
    encrypt_config,
    render_report_html,
    render_scan_digest_email,
)

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


def _make_valid_1x1_png_bytes() -> bytes:
    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x0f\x76\x6e")
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _make_valid_1x1_png_data_uri() -> str:
    return f"data:image/png;base64,{base64.b64encode(_make_valid_1x1_png_bytes()).decode('ascii')}"


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


# ---------------------------------------------------------------------------
# Workstream B: INV-09-Safe White-Label PDF Rendering Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_white_label_pdf_renders_brand_name_color_and_inline_png_with_zero_blocked_fetches(
    tmp_path: Path,
    lang: Literal["en", "ckb", "ar"],
) -> None:
    png_uri = _make_valid_1x1_png_data_uri()
    report = ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Client Corp",
        domain_hostname="portal.client.example",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=lang,
        security_score=88,
        severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "total": 1},
        executive_overview="White-label executive assessment summary.",
        findings=[
            ReportFindingEntry(
                title="Missing HSTS Header",
                severity="high",
                plugin_id="passive_http_hygiene",
                target="https://portal.client.example/",
                cwe_id="CWE-319",
                status="open",
                executive_summary="HTTPS service is missing Strict-Transport-Security.",
                business_risk="Downgrade attacks could expose user credentials on open networks.",
                remediation_steps=["Add Strict-Transport-Security header with 1-year max-age."],
            )
        ],
        brand_display_name="Acme Cyber Advisory",
        brand_primary_color="#0f766e",
        brand_logo_data_uri=png_uri,
    )

    html = render_report_html(report)
    assert "Acme Cyber Advisory" in html
    assert "--brand-accent: #0f766e;" in html
    assert f'<img class="brand-logo" src="{png_uri}" alt="" />' in html
    assert "SecScan" not in html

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


def test_pdf_builder_and_url_fetcher_block_svg_html_and_imds_urls(tmp_path: Path) -> None:
    svg_uri = (
        "data:image/svg+xml;base64,"
        + base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode("ascii")
    )
    spoofed_png_uri = (
        "data:image/png;base64," + base64.b64encode(b"<html>not a png</html>").decode("ascii")
    )

    # 1. Hostile inputs passed into ExecutiveReportData are stripped/ignored before render.
    for hostile_logo in (svg_uri, "http://169.254.169.254/logo.png", "file:///etc/passwd"):
        report = ExecutiveReportData(
            organization_id=uuid.uuid4(),
            organization_name="Hostile Test",
            domain_hostname="app.example.com",
            scan_job_id=uuid.uuid4(),
            generated_at=datetime.now(UTC),
            report_language="en",
            security_score=72,
            severity_counts={"total": 0},
            executive_overview="Hostile branding payload defense test.",
            findings=[],
            brand_display_name="Safe Brand",
            brand_primary_color="#000; background:url(http://169.254.169.254/leak)",
            brand_logo_data_uri=hostile_logo,
        )
        html = render_report_html(report)
        assert "<img" not in html
        assert "169.254.169.254" not in html
        assert "--brand-accent: #1d4ed8;" in html

        fetcher = DenyAllURLFetcher()
        built = build_executive_pdf(
            report,
            storage=LocalFileReportStorage(tmp_path),
            url_fetcher=fetcher,
        )
        assert built.pdf_bytes.startswith(b"%PDF-")
        assert fetcher.fetch_attempt_count == 0

    # 2. DenyAllURLFetcher itself allows ONLY validated PNG/JPEG data URIs and blocks all others.
    fetcher = DenyAllURLFetcher()
    png_bytes = _make_valid_1x1_png_bytes()
    allowed = fetcher(_make_valid_1x1_png_data_uri())
    assert allowed == {"string": png_bytes, "mime_type": "image/png"}
    assert fetcher.fetch_attempt_count == 0

    blocked_targets = (
        svg_uri,
        spoofed_png_uri,
        "data:text/html;base64,PGh0bWw+PC9odG1sPg==",
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.invalid/pixel.png",
        "file:///etc/passwd",
    )
    for bad_url in blocked_targets:
        with pytest.raises(RenderContainmentViolationError):
            fetcher(bad_url)
    assert fetcher.fetch_attempt_count == len(blocked_targets)


# ---------------------------------------------------------------------------
# Workstream C: Branded HTML + Plain-Text Executive Email Digests & Resend Wiring
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_render_scan_digest_email_multilingual_escapes_xss_and_strips_bidi(
    lang: Literal["en", "ckb", "ar"],
) -> None:
    digest = render_scan_digest_email(
        ScanEmailDigestInput(
            domain_hostname="app.example.com",
            scan_job_id="11111111-2222-4333-8444-555555555555",
            security_score=84,
            score_delta=6,
            new_count=2,
            reopened_count=1,
            resolved_count=3,
            total_open=4,
            top_findings=(
                EmailDigestFinding(
                    title='<script>alert(1)</script> \u202eSpoofed Header',
                    severity="critical",
                    cwe_id="CWE-79",
                    target_url="https://app.example.com/login",
                ),
            ),
            report_language=lang,
            brand_display_name="Acme Cyber Advisory",
            brand_primary_color="#0f766e",
            dashboard_url="https://app.secscan.ai/dashboard",
        )
    )

    assert "Acme Cyber Advisory" in digest.subject
    assert "84/100" in digest.subject
    expected_dir = 'dir="rtl"' if lang in ("ckb", "ar") else 'dir="ltr"'
    assert expected_dir in digest.html
    assert "#0f766e" in digest.html
    assert "+6" in digest.html
    assert "https://app.secscan.ai/dashboard" in digest.html
    # Strict XSS escaping & BiDi stripping
    assert "<script>" not in digest.html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in digest.html
    assert "\u202e" not in digest.html
    assert "\u202e" not in digest.text
    # Crisp plain-text fallback
    assert "Acme Cyber Advisory" in digest.text
    assert "84/100" in digest.text
    assert "CWE-79" in digest.text
    assert "https://app.secscan.ai/dashboard" in digest.text

    # Disallowed javascript: CTA URL is stripped cleanly
    bad_cta_digest = render_scan_digest_email(
        ScanEmailDigestInput(
            domain_hostname="app.example.com",
            scan_job_id="scan-1",
            security_score=90,
            dashboard_url="javascript:alert(1)",
        )
    )
    assert "javascript:" not in bad_cta_digest.html.lower()
    assert "javascript:" not in bad_cta_digest.text.lower()


async def test_notifier_dispatches_branded_html_and_text_digest_to_resend(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    channel_id = uuid.uuid4()
    now = datetime.now(UTC)

    captured_requests: list[dict[str, object]] = []

    def _resend_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": "re_test_12345"})

    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO organizations "
                "(id, name, slug, plan_tier, max_scans_per_month, report_language, "
                "max_subdomains_per_domain, brand_display_name, brand_primary_color) "
                "VALUES (:id, :name, :slug, 'agency', 500, 'en', 100, :brand, :color)"
            ),
            {
                "id": org_id,
                "name": "Agency Digest Test Org",
                "slug": f"agency-digest-{org_id.hex[:8]}",
                "brand": "Acme Cyber Advisory",
                "color": "#0f766e",
            },
        )
        await session.execute(
            domains_table.insert().values(
                id=domain_id,
                organization_id=org_id,
                hostname=f"digest-{org_id.hex[:6]}.example.com",
                verification_token="secscan-verify=" + "a" * 64,
                verification_method="dns_txt",
                is_verified=True,
                scan_cadence="manual",
                preferred_scan_hour_utc=2,
            )
        )
        await session.execute(
            scan_jobs_table.insert().values(
                id=scan_id,
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status="completed",
                score=78,
                findings_summary={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
                attempt_count=1,
                created_at=now,
                updated_at=now,
            )
        )
        await session.execute(
            notification_channels_table.insert().values(
                id=channel_id,
                organization_id=org_id,
                name="Executive Digest Email",
                channel_type="email",
                encrypted_config=encrypt_config(
                    {"email": "ciso@client.example"},
                    _TEST_AES_KEY,
                ),
                min_severity="high",
                is_enabled=True,
                created_at=now,
            )
        )
        await session.commit()

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_resend_handler)) as cli:
            dispatcher = NotificationDispatcher(
                channel_encryption_key=_TEST_AES_KEY,
                env="production",
                resend_api_key="re_test_" + "synthetic_key_only",
                resend_from_email="reports@agency.example",
                dashboard_url="https://app.secscan.ai/dashboard",
                http_client=cli,
            )
            async with session_factory() as session:
                stats = await dispatcher.dispatch_scan_completed(
                    session,
                    organization_id=org_id,
                    scan_job_id=scan_id,
                    domain_hostname=f"digest-{org_id.hex[:6]}.example.com",
                    score=78,
                    score_delta=-4,
                    findings_summary={"critical": 1, "high": 0, "total": 1},
                    new_findings_count=1,
                    reopened_findings_count=0,
                    resolved_findings_count=2,
                    top_findings=(
                        AlertFindingSummary(
                            title="Exposed <script>.env</script> File",
                            severity="critical",
                            affected_url="https://app.example.com/.env",
                            cwe_id="CWE-538",
                        ),
                    ),
                    report_language="en",
                    brand_display_name="Acme Cyber Advisory",
                    brand_primary_color="#0f766e",
                )
                await session.commit()

                assert stats["delivered"] == 1
                assert len(captured_requests) == 1
                sent = captured_requests[0]
                assert sent["from"] == "reports@agency.example"
                assert sent["to"] == ["ciso@client.example"]
                assert "Acme Cyber Advisory" in str(sent["subject"])
                assert "html" in sent and "text" in sent
                html_out = str(sent["html"])
                assert "#0f766e" in html_out
                assert "&lt;script&gt;.env&lt;/script&gt;" in html_out
                assert "<script>" not in html_out.lower()
                assert "CWE-538" in html_out
                assert "https://app.secscan.ai/dashboard" in html_out

                deliveries = (
                    await session.execute(
                        select(webhook_deliveries_table).where(
                            webhook_deliveries_table.c.channel_id == channel_id
                        )
                    )
                ).all()
                assert len(deliveries) == 1
                assert deliveries[0].status == "delivered"
                assert deliveries[0].http_status == 200
    finally:
        async with session_factory() as session:
            await session.execute(
                delete(organizations_table).where(organizations_table.c.id == org_id)
            )
            await session.commit()
