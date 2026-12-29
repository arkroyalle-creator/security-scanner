"""v4.0 red-team and integration tests for urlnorm, crypto, WeasyPrint PDF, and notifier."""

import base64
import hashlib
import os
import shutil
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import httpx
import pytest
import weasyprint
from cryptography.exceptions import InvalidTag
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import UnifiedFinding
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    findings_table,
    notification_channels_table,
    scan_reports_table,
    webhook_deliveries_table,
)
from scanner_worker.plugins.urlnorm import normalize_url
from scanner_worker.reporting import (
    DenyAllURLFetcher,
    EnvelopeCryptoError,
    ExecutiveReportData,
    LocalFileReportStorage,
    NotificationDispatcher,
    RenderContainmentViolationError,
    ReportFindingEntry,
    build_executive_pdf,
    compile_html_to_pdf,
    compute_hmac_signature,
    decrypt_config,
    encrypt_config,
    render_report_html,
)
from scanner_worker.worker import build_default_plugins, run_scan_job


class _StubHostResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    async def resolve_ips(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname.lower(), [])


def _fresh_aes_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _sample_report_data(
    *,
    report_language: Literal["en", "ar", "ckb"] = "en",
    findings: list[ReportFindingEntry] | None = None,
) -> ExecutiveReportData:
    default_findings = [
        ReportFindingEntry(
            title="Missing Strict-Transport-Security Header",
            severity="medium",
            plugin_id="passive_http_hygiene",
            target="https://app.example.com/",
            cwe_id="CWE-319",
            status="open",
            executive_summary=(
                "The HTTPS service omits Strict-Transport-Security headers on its primary endpoint."
            ),
            business_risk=(
                "Users connecting over untrusted networks face protocol downgrade exposure."
            ),
            remediation_steps=[
                "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                "Validate HTTPS redirects on port 80.",
            ],
            code_fix_snippet=(
                'add_header Strict-Transport-Security "max-age=31536000" always;'
            ),
            evidence={"url": "https://app.example.com/", "status_code": 200},
        )
    ]
    return ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Acme Security Ltd",
        domain_hostname="app.example.com",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=report_language,
        security_score=88,
        severity_counts={"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0, "total": 1},
        executive_overview=(
            "Automated passive security assessment completed for app.example.com with score 88/100."
        ),
        findings=findings if findings is not None else default_findings,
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
# 1. URL Normalization (§5.4) & Fingerprint Stability Tests
# ---------------------------------------------------------------------------


def test_normalize_url_canonicalizes_scheme_host_default_port_slash_query_and_fragment() -> None:
    raw = "https://Example.COM:443/api/?b=2&a=1#frag"
    assert normalize_url(raw) == "https://example.com/api?a=1&b=2"


def test_normalize_url_preserves_root_slash_and_non_default_ports() -> None:
    assert normalize_url("http://Example.COM:80/") == "http://example.com/"
    assert normalize_url("http://Example.COM:80") == "http://example.com/"
    assert normalize_url("http://mock-target:8080/admin/") == "http://mock-target:8080/admin"
    assert normalize_url("https://api.example.com:8443/v1/?z=1&a=2") == (
        "https://api.example.com:8443/v1?a=2&z=1"
    )


def test_normalize_url_encodes_idn_to_punycode_and_handles_non_http_targets() -> None:
    assert (
        normalize_url("https://bücher.example.com:443/items/?k=v#top")
        == "https://xn--bcher-kva.example.com/items?k=v"
    )
    assert normalize_url("DNS:TXT:Example.COM") == "dns:txt:example.com"
    assert normalize_url("Example.COM:443") == "example.com:443"


def test_unified_finding_fingerprint_identical_across_url_variants() -> None:
    f1 = UnifiedFinding(
        plugin_id="passive_http_hygiene",
        check_id="missing_hsts",
        asset_value="https://Example.COM:443",
        location="https://Example.COM:443/api/?b=2&a=1#section",
        title="Missing HSTS",
        severity="medium",
        remediation_summary="Enable HSTS.",
    )
    f2 = UnifiedFinding(
        plugin_id="passive_http_hygiene",
        check_id="missing_hsts",
        asset_value="https://example.com",
        location="https://example.com/api?a=1&b=2",
        title="Missing HSTS",
        severity="medium",
        remediation_summary="Enable HSTS.",
    )
    assert f1.normalized_target == "https://example.com/api?a=1&b=2"
    assert f2.normalized_target == "https://example.com/api?a=1&b=2"
    assert f1.fingerprint() == f2.fingerprint()


# ---------------------------------------------------------------------------
# 2. Envelope Encryption (AES-256-GCM) Tests
# ---------------------------------------------------------------------------


def test_envelope_crypto_round_trip_and_unique_nonces() -> None:
    key = _fresh_aes_key()
    payload = {"url": "https://hooks.example.com/v1/notify", "secret": "whsec_demo_value_123"}

    blob1 = encrypt_config(payload, key)
    blob2 = encrypt_config(payload, key)

    assert blob1 != blob2  # Random 12-byte nonce per encryption.
    assert b"hooks.example.com" not in blob1
    assert b"whsec_demo_value_123" not in blob1
    assert decrypt_config(blob1, key) == payload
    assert decrypt_config(blob2, key) == payload


def test_envelope_crypto_rejects_tampered_ciphertext_wrong_key_and_bad_keys() -> None:
    key1 = _fresh_aes_key()
    key2 = _fresh_aes_key()
    blob = encrypt_config({"url": "https://hooks.example.com/alert"}, key1)

    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_config(bytes(tampered), key1)

    with pytest.raises(InvalidTag):
        decrypt_config(blob, key2)

    with pytest.raises(EnvelopeCryptoError):
        encrypt_config({"a": 1}, base64.urlsafe_b64encode(b"too-short").decode("ascii"))

    with pytest.raises(EnvelopeCryptoError):
        decrypt_config(b"\x01short", key1)


# ---------------------------------------------------------------------------
# 3. WeasyPrint Executive PDF Generation (EN LTR & AR/CKB RTL) Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lang", "expected_dir"),
    [
        ("en", 'dir="ltr"'),
        ("ar", 'dir="rtl"'),
        ("ckb", 'dir="rtl"'),
    ],
)
def test_build_executive_pdf_renders_ltr_and_rtl_with_valid_magic_and_sha256(
    tmp_path: Path,
    lang: Literal["en", "ar", "ckb"],
    expected_dir: str,
) -> None:
    data = _sample_report_data(report_language=lang)
    html = render_report_html(data)
    assert f'lang="{lang}"' in html
    assert expected_dir in html

    storage = LocalFileReportStorage(tmp_path)
    built = build_executive_pdf(data, storage=storage)

    assert built.blocked_fetch_attempts == 0
    assert built.pdf_bytes.startswith(b"%PDF-")
    assert built.file_size_bytes == len(built.pdf_bytes)
    assert built.file_size_bytes > 1000
    assert built.sha256_hash == hashlib.sha256(built.pdf_bytes).hexdigest()

    stored_path = tmp_path / built.storage_key
    assert stored_path.is_file()
    assert stored_path.read_bytes() == built.pdf_bytes


def test_local_file_report_storage_blocks_path_traversal(tmp_path: Path) -> None:
    storage = LocalFileReportStorage(tmp_path)
    with pytest.raises(ValueError, match="Path traversal blocked"):
        storage._safe_resolve("../../etc/passwd")


# ---------------------------------------------------------------------------
# 4. Red-Team PDF Renderer Containment Tests (INV-09 / ADR-012)
# ---------------------------------------------------------------------------


def test_redteam_malicious_html_in_evidence_is_escaped_and_triggers_zero_fetches(
    tmp_path: Path,
) -> None:
    evil_finding = ReportFindingEntry(
        title='XSS <script>alert(1)</script> & <img src="http://169.254.169.254/latest/meta-data/">',
        severity="high",
        plugin_id="passive_http_hygiene",
        target="https://evil.example.com/",
        cwe_id="CWE-79",
        status="open",
        executive_summary=(
            'Payload <img src="http://169.254.169.254/latest/meta-data/"> reflected safely.'
        ),
        business_risk=(
            "Potential HTML injection if rendered without escaping in downstream reports."
        ),
        remediation_steps=[
            'Escape output properly and strip <iframe src="file:///etc/passwd"> tags.',
        ],
        code_fix_snippet='<script>alert("xss")</script>',
        evidence={
            "banner": '<img src="http://169.254.169.254/latest/meta-data/">',
            "script": "<script>alert(1)</script>",
        },
    )
    data = _sample_report_data(findings=[evil_finding])
    rendered_html = render_report_html(data)

    # Confirm Jinja2 autoescape converted raw HTML tags into safe entities.
    assert '<img src="http://169.254.169.254' not in rendered_html
    assert "<script>alert(1)</script>" not in rendered_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered_html

    fetcher = DenyAllURLFetcher()
    built = build_executive_pdf(
        data,
        storage=LocalFileReportStorage(tmp_path),
        url_fetcher=fetcher,
    )
    assert built.pdf_bytes.startswith(b"%PDF-")
    assert built.blocked_fetch_attempts == 0
    assert fetcher.blocked_attempts == 0


def test_redteam_raw_img_imds_passed_directly_to_weasyprint_is_blocked() -> None:
    malicious_html = '<html><body><img src="http://169.254.169.254/latest/meta-data/"></body></html>'

    # 1. Direct WeasyPrint call with DenyAllURLFetcher blocks fetch and records attempt.
    direct_fetcher = DenyAllURLFetcher()
    try:
        weasyprint.HTML(string=malicious_html, url_fetcher=direct_fetcher).write_pdf()
    except RenderContainmentViolationError:
        pass
    assert direct_fetcher.blocked_attempts >= 1
    assert any("169.254.169.254" in u for u in direct_fetcher.blocked_urls)

    # 2. compile_html_to_pdf ALWAYS raises RenderContainmentViolationError fail-closed.
    wrapper_fetcher = DenyAllURLFetcher()
    with pytest.raises(RenderContainmentViolationError):
        compile_html_to_pdf(malicious_html, url_fetcher=wrapper_fetcher)
    assert wrapper_fetcher.blocked_attempts >= 1


@pytest.mark.parametrize(
    "malicious_html",
    [
        '<html><head><link rel="stylesheet" href="file:///etc/passwd"></head><body>x</body></html>',
        '<html><head><style>@import url("http://127.0.0.1:8080/leak.css");</style></head>'
        "<body>x</body></html>",
        '<html><body><object data="https://attacker.example.com/ssrf.svg"></object></body></html>',
    ],
)
def test_redteam_deny_all_url_fetcher_blocks_file_css_and_external_objects(
    malicious_html: str,
) -> None:
    fetcher = DenyAllURLFetcher()
    with pytest.raises(RenderContainmentViolationError):
        compile_html_to_pdf(malicious_html, url_fetcher=fetcher)
    assert fetcher.blocked_attempts >= 1


# ---------------------------------------------------------------------------
# 5. Red-Team Webhook SSRF, HMAC Signature, Threshold & Email Notifier Tests
# ---------------------------------------------------------------------------


def test_compute_hmac_signature_matches_rfc_spec() -> None:
    hmac_key = "whsec_" + "signing_test_key_123"
    ts = "1735500000"
    body = b'{"event":"scan.completed","score":92}'
    sig = compute_hmac_signature(hmac_key, ts, body)
    assert sig.startswith("sha256=")
    assert len(sig) == len("sha256=") + 64
    assert sig == compute_hmac_signature(hmac_key, ts, body)
    assert sig != compute_hmac_signature("different_key_999", ts, body)


async def _seed_org_and_scan_for_notifier(
    session: AsyncSession,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)

    await session.execute(
        text(
            "INSERT INTO organizations (id, name, slug, report_language) "
            "VALUES (:id, :name, :slug, 'en')"
        ),
        {"id": org_id, "name": "Notifier Org", "slug": f"notify-{org_id.hex[:10]}"},
    )
    await session.execute(
        text(
            "INSERT INTO domains (id, organization_id, hostname, verification_token, "
            "is_verified, verified_at, verification_expires_at) "
            "VALUES (:id, :org_id, :host, :tok, TRUE, :now, :exp)"
        ),
        {
            "id": domain_id,
            "org_id": org_id,
            "host": f"notify-{org_id.hex[:6]}.example.com",
            "tok": f"secscan-verify={'c' * 64}",
            "now": now,
            "exp": now + timedelta(days=90),
        },
    )
    await session.execute(
        text(
            "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
            "VALUES (:id, :org_id, :domain_id, 'manual', 'completed')"
        ),
        {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
    )
    await session.flush()
    return (org_id, domain_id, scan_id)


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://127.0.0.1:8080/hook",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal-webhook",
        "https://rebinding.example.com/hook",
    ],
)
async def test_redteam_webhook_ssrf_blocked_before_http_and_logged_as_failed(
    session_factory: async_sessionmaker[AsyncSession],
    ssrf_url: str,
) -> None:
    key = _fresh_aes_key()
    http_calls: list[str] = []

    def _forbid_http(request: httpx.Request) -> httpx.Response:
        http_calls.append(str(request.url))
        return httpx.Response(200, text="should never be called")

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan_for_notifier(session)
            ch_id = uuid.uuid4()
            await session.execute(
                notification_channels_table.insert().values(
                    id=ch_id,
                    organization_id=org_id,
                    name="Evil SSRF Hook",
                    channel_type="webhook",
                    encrypted_config=encrypt_config({"url": ssrf_url, "secret": "s" * 16}, key),
                    min_severity="low",
                    is_enabled=True,
                    created_at=datetime.now(UTC),
                )
            )
            await session.commit()

        dispatcher = NotificationDispatcher(
            channel_encryption_key=key,
            env="development",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_forbid_http)),
            host_resolver=_StubHostResolver({"rebinding.example.com": ["10.0.0.99"]}),
        )

        async with session_factory() as session:
            stats = await dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="target.example.com",
                score=72,
                findings_summary={"high": 1, "total": 1},
            )
            await session.commit()

            deliveries = (
                await session.execute(
                    select(
                        webhook_deliveries_table.c.status,
                        webhook_deliveries_table.c.http_status,
                        webhook_deliveries_table.c.error_detail,
                    ).where(
                        webhook_deliveries_table.c.organization_id == org_id,
                        webhook_deliveries_table.c.channel_id == ch_id,
                    )
                )
            ).all()

        assert http_calls == []
        assert stats["failed"] == 1
        assert stats["delivered"] == 0
        assert len(deliveries) == 1
        assert deliveries[0].status == "failed"
        assert deliveries[0].http_status is None
        assert "SSRF blocked" in str(deliveries[0].error_detail)
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


async def test_public_webhook_delivers_with_verifiable_hmac_signature_and_respects_min_severity(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    key = _fresh_aes_key()
    signing_key = "whsec_" + "live_hmac_key_abcdef0123"
    captured: list[tuple[dict[str, str], bytes]] = []

    def _ok_webhook(request: httpx.Request) -> httpx.Response:
        captured.append((dict(request.headers), request.content))
        return httpx.Response(202, json={"accepted": True})

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan_for_notifier(session)
            ch_high = uuid.uuid4()
            ch_critical = uuid.uuid4()
            await session.execute(
                notification_channels_table.insert().values([
                    {
                        "id": ch_high,
                        "organization_id": org_id,
                        "name": "SOC Webhook",
                        "channel_type": "webhook",
                        "encrypted_config": encrypt_config(
                            {
                                "url": "https://hooks.public-soc.example.com/events",
                                "secret": signing_key,
                            },
                            key,
                        ),
                        "min_severity": "high",
                        "is_enabled": True,
                        "created_at": datetime.now(UTC),
                    },
                    {
                        "id": ch_critical,
                        "organization_id": org_id,
                        "name": "Pager Critical Only",
                        "channel_type": "webhook",
                        "encrypted_config": encrypt_config(
                            {"url": "https://hooks.public-soc.example.com/critical"},
                            key,
                        ),
                        "min_severity": "critical",
                        "is_enabled": True,
                        "created_at": datetime.now(UTC),
                    },
                ])
            )
            await session.commit()

        dispatcher = NotificationDispatcher(
            channel_encryption_key=key,
            env="production",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_ok_webhook)),
            host_resolver=_StubHostResolver({"hooks.public-soc.example.com": ["93.184.216.34"]}),
        )

        async with session_factory() as session:
            stats = await dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=78,
                findings_summary={"critical": 0, "high": 1, "medium": 2, "total": 3},
            )
            await session.commit()

            deliveries = (
                await session.execute(
                    select(
                        webhook_deliveries_table.c.channel_id,
                        webhook_deliveries_table.c.status,
                        webhook_deliveries_table.c.http_status,
                    ).where(webhook_deliveries_table.c.organization_id == org_id)
                )
            ).all()

        assert stats == {"delivered": 1, "failed": 0, "skipped": 1}
        assert len(captured) == 1
        req_headers, req_body = captured[0]
        ts = req_headers["x-secscan-timestamp"]
        sig = req_headers["x-secscan-signature"]
        assert sig == compute_hmac_signature(signing_key, ts, req_body)

        assert len(deliveries) == 1
        assert deliveries[0].channel_id == ch_high
        assert deliveries[0].status == "delivered"
        assert deliveries[0].http_status == 202
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


async def test_email_channel_dispatches_via_resend_or_skips_when_unconfigured(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    key = _fresh_aes_key()
    synthetic_resend_key = "re_" + "test_token_" + "0123456789abcdef"
    resend_calls: list[httpx.Request] = []

    def _resend_ok(request: httpx.Request) -> httpx.Response:
        resend_calls.append(request)
        return httpx.Response(200, json={"id": "email_123"})

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan_for_notifier(session)
            await session.execute(
                notification_channels_table.insert().values(
                    id=uuid.uuid4(),
                    organization_id=org_id,
                    name="Security Inbox",
                    channel_type="email",
                    encrypted_config=encrypt_config({"email": "secops@example.com"}, key),
                    min_severity="medium",
                    is_enabled=True,
                    created_at=datetime.now(UTC),
                )
            )
            await session.commit()

        # 1. Without RESEND_API_KEY -> cleanly skipped.
        skip_dispatcher = NotificationDispatcher(channel_encryption_key=key, resend_api_key=None)
        async with session_factory() as session:
            skip_stats = await skip_dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=82,
                findings_summary={"medium": 1, "total": 1},
            )
        assert skip_stats["skipped"] == 1
        assert len(resend_calls) == 0

        # 2. With RESEND_API_KEY -> delivered via Resend REST API.
        send_dispatcher = NotificationDispatcher(
            channel_encryption_key=key,
            resend_api_key=synthetic_resend_key,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_resend_ok)),
        )
        async with session_factory() as session:
            send_stats = await send_dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=82,
                findings_summary={"medium": 1, "total": 1},
            )
            await session.commit()

        assert send_stats["delivered"] == 1
        assert len(resend_calls) == 1
        assert resend_calls[0].headers["authorization"] == f"Bearer {synthetic_resend_key}"
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


# ---------------------------------------------------------------------------
# 6. End-to-End Live mock-target Scan Generates PDF Report & normalized_target
# ---------------------------------------------------------------------------


async def test_run_scan_job_live_mock_target_persists_normalized_target_and_pdf_report(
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
            {"id": org_id, "name": "PDF E2E Org", "slug": f"pdf-e2e-{org_id.hex[:10]}"},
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
                "tok": f"secscan-verify={'d' * 64}",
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
        assert outcome["report_storage_key"] == f"{org_id}/{scan_id}.pdf"

        async with session_factory() as session:
            # Verify normalized_target persisted on every finding.
            finding_targets = [
                row[0]
                for row in (
                    await session.execute(
                        select(findings_table.c.normalized_target).where(
                            findings_table.c.organization_id == org_id,
                            findings_table.c.domain_id == domain_id,
                        )
                    )
                ).all()
            ]
            assert len(finding_targets) >= 5
            assert all(isinstance(t, str) and len(t) > 0 for t in finding_targets)

            # Verify scan_reports metadata row matches PDF bytes on shared volume.
            report_row = (
                await session.execute(
                    select(
                        scan_reports_table.c.storage_key,
                        scan_reports_table.c.sha256_hash,
                        scan_reports_table.c.file_size_bytes,
                        scan_reports_table.c.format,
                    ).where(
                        scan_reports_table.c.organization_id == org_id,
                        scan_reports_table.c.scan_job_id == scan_id,
                    )
                )
            ).one()

        assert report_row.format == "pdf"
        pdf_file = reports_base / str(report_row.storage_key)
        assert pdf_file.is_file()
        pdf_bytes = pdf_file.read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) == int(report_row.file_size_bytes)
        assert hashlib.sha256(pdf_bytes).hexdigest() == str(report_row.sha256_hash)
    finally:
        org_report_dir = reports_base / str(org_id)
        if org_report_dir.exists():
            shutil.rmtree(org_report_dir, ignore_errors=True)
        async with session_factory() as cleanup:
            await cleanup.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
            await cleanup.commit()
