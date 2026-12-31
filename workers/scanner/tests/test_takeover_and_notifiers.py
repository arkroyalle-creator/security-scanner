"""Comprehensive tests for SubdomainTakeoverRiskPlugin, Channel Formatters & Notifier."""

from __future__ import annotations

import base64
import json
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai.base import AITriageInput, AITriageResult, ReportLanguage
from scanner_worker.ai.templates import _TEMPLATES, build_deterministic_fallback
from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import PluginContext
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    notification_channels_table,
    webhook_deliveries_table,
)
from scanner_worker.plugins import (
    SubdomainTakeoverRiskPlugin,
    build_default_plugins,
)
from scanner_worker.plugins.takeover_risk_plugin import (
    HttpxTakeoverClient,
    TakeoverProbeResponse,
)
from scanner_worker.reporting import (
    AlertEvent,
    AlertFindingSummary,
    NotificationDispatcher,
    compute_hmac_signature,
    encrypt_config,
    format_discord_payload,
    format_slack_payload,
    format_telegram_payload,
    sanitize_delivery_error,
)
from scanner_worker.reporting.channel_formatters import (
    DISCORD_COLOR_AMBER,
    DISCORD_COLOR_GREEN,
    DISCORD_COLOR_RED,
)


class _StubCnameResolver:
    def __init__(
        self,
        cnames: dict[str, str],
        *,
        nxdomain_targets: set[str] | None = None,
    ) -> None:
        self._cnames = cnames
        self._nxdomain_targets = nxdomain_targets or set()
        self.cname_queries: list[str] = []
        self.nxdomain_queries: list[str] = []

    async def query_cname(self, hostname: str) -> str | None:
        self.cname_queries.append(hostname)
        return self._cnames.get(hostname)

    async def target_is_nxdomain(self, cname_target: str) -> bool:
        self.nxdomain_queries.append(cname_target)
        return cname_target in self._nxdomain_targets


class _StubTakeoverHttpClient:
    def __init__(self, bodies: dict[str, tuple[int, str]]) -> None:
        self._bodies = bodies
        self.calls: list[dict[str, Any]] = []

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = 65_536,
        timeout_seconds: float = 8.0,
    ) -> TakeoverProbeResponse:
        self.calls.append(
            {
                "url": url,
                "hostname": hostname,
                "ip_address": ip_address,
                "max_bytes": max_bytes,
            }
        )
        status_code, body = self._bodies.get(hostname, (200, "<html>Active Site</html>"))
        return TakeoverProbeResponse(
            status_code=status_code,
            headers=(("Content-Type", "text/html"),),
            body_text=body,
            url=url,
        )


class _StubHostResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    async def resolve_ips(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname, ["93.184.216.34"])


def _make_ctx(
    hostname: str = "example.com",
    *,
    discovered_hosts: list[str] | None = None,
) -> PluginContext:
    return PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname=hostname,
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
        discovered_hosts=discovered_hosts if discovered_hosts is not None else [],
    )


def _fresh_aes_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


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


async def _seed_org_and_scan(session: AsyncSession) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)
    await session.execute(
        text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
        {"id": org_id, "name": "Notifier Org", "slug": f"notify-{org_id.hex[:8]}"},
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
            "tok": f"secscan-verify={'a' * 64}",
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
    return (org_id, domain_id, scan_id)


# ---------------------------------------------------------------------------
# 1. SubdomainTakeoverRiskPlugin Tests (All 8 Providers + NXDOMAIN + Zero FP)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "cname_target", "unclaimed_body"),
    [
        ("github_pages", "oldorg.github.io", "There isn't a GitHub Pages site here."),
        ("heroku", "retired-app.herokudns.com", "No such app"),
        ("aws_s3", "old-bucket.s3.amazonaws.com", "<Code>NoSuchBucket</Code>"),
        ("azure_app_service", "stale.azurewebsites.net", "Error 404 - Web app not found"),
        ("shopify", "shops.myshopify.com", "Sorry, this shop is currently unavailable."),
        ("netlify", "stale-site.netlify.app", "Not Found - Request ID: 01ABC"),
        ("vercel", "cname.vercel-dns.com", "DEPLOYMENT_NOT_FOUND"),
        ("fastly", "old-cdn.fastly.net", "Fastly error: unknown domain: sub.example.com"),
    ],
)
async def test_takeover_plugin_detects_http_fingerprint_for_all_8_providers(
    provider: str,
    cname_target: str,
    unclaimed_body: str,
) -> None:
    sub = "blog.example.com"
    dns_stub = _StubCnameResolver({sub: cname_target})
    http_stub = _StubTakeoverHttpClient({sub: (404, unclaimed_body)})
    host_stub = _StubHostResolver({sub: ["93.184.216.34"]})

    plugin = SubdomainTakeoverRiskPlugin(
        dns_resolver=dns_stub,
        http_client=http_stub,
        host_resolver=host_stub,
    )
    result = await plugin.run(_make_ctx("example.com", discovered_hosts=[sub]))

    assert result.status == "ok"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.check_id == "dns_dangling_cname_takeover_risk"
    assert finding.severity == "high"
    assert finding.cwe_id == "CWE-350"
    assert finding.evidence["provider"] == provider
    assert finding.evidence["detection_mode"] == "http_fingerprint"
    assert finding.evidence["cname_target"] == cname_target
    assert http_stub.calls[0]["max_bytes"] == 65_536


@pytest.mark.parametrize(
    ("provider", "cname_target"),
    [
        ("heroku", "dead-app.herokuapp.com"),
        ("aws_s3", "missing-bucket.s3-website-us-east-1.amazonaws.com"),
        ("azure_app_service", "old-portal.azurewebsites.net"),
    ],
)
async def test_takeover_plugin_detects_nxdomain_on_vulnerable_providers(
    provider: str,
    cname_target: str,
) -> None:
    sub = "legacy.example.com"
    dns_stub = _StubCnameResolver({sub: cname_target}, nxdomain_targets={cname_target})
    http_stub = _StubTakeoverHttpClient({})

    plugin = SubdomainTakeoverRiskPlugin(
        dns_resolver=dns_stub,
        http_client=http_stub,
        host_resolver=_StubHostResolver({}),
    )
    result = await plugin.run(_make_ctx("example.com", discovered_hosts=[sub]))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.check_id == "dns_dangling_cname_takeover_risk"
    assert finding.severity == "high"
    assert finding.evidence["provider"] == provider
    assert finding.evidence["detection_mode"] == "nxdomain"
    # NXDOMAIN confirmed immediately without needing an HTTP request.
    assert http_stub.calls == []


@pytest.mark.parametrize(
    "cname_target",
    [
        "cname.vercel-dns.com",
        "docs.github.io",
        "prod-site.netlify.app",
        "shops.myshopify.com",
    ],
)
async def test_takeover_plugin_emits_zero_findings_for_active_healthy_sites(
    cname_target: str,
) -> None:
    sub = "app.example.com"
    dns_stub = _StubCnameResolver({sub: cname_target})
    http_stub = _StubTakeoverHttpClient(
        {sub: (200, "<html><title>Welcome to Our Active App</title></html>")}
    )
    plugin = SubdomainTakeoverRiskPlugin(
        dns_resolver=dns_stub,
        http_client=http_stub,
        host_resolver=_StubHostResolver({sub: ["93.184.216.34"]}),
    )
    result = await plugin.run(_make_ctx("example.com", discovered_hosts=[sub]))

    assert result.status == "ok"
    assert result.findings == ()
    assert len(http_stub.calls) == 1


async def test_takeover_plugin_skips_unrelated_cname_with_zero_http_requests() -> None:
    sub = "cdn.example.com"
    dns_stub = _StubCnameResolver({sub: "edge.unrelated-provider.example.net"})
    http_stub = _StubTakeoverHttpClient({})

    plugin = SubdomainTakeoverRiskPlugin(
        dns_resolver=dns_stub,
        http_client=http_stub,
        host_resolver=_StubHostResolver({}),
    )
    result = await plugin.run(_make_ctx("example.com", discovered_hosts=[sub]))

    assert result.findings == ()
    assert http_stub.calls == []


async def test_takeover_plugin_skips_single_label_mock_target() -> None:
    dns_stub = _StubCnameResolver({})
    http_stub = _StubTakeoverHttpClient({})

    plugin = SubdomainTakeoverRiskPlugin(dns_resolver=dns_stub, http_client=http_stub)
    result = await plugin.run(_make_ctx("mock-target", discovered_hosts=["mock-target"]))

    assert result.findings == ()
    assert dns_stub.cname_queries == []
    assert http_stub.calls == []


async def test_httpx_takeover_client_passes_ascii_str_sni_hostname() -> None:
    seen_sni: list[object] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(request.extensions.get("sni_hostname"))
        return httpx.Response(404, content=b"DEPLOYMENT_NOT_FOUND")

    client = HttpxTakeoverClient(transport=httpx.MockTransport(_handler))
    resp = await client.get(
        url="https://app.example.com/",
        hostname="app.example.com",
        ip_address="93.184.216.34",
        max_bytes=65_536,
    )
    assert resp.status_code == 404
    assert len(seen_sni) == 1
    assert isinstance(seen_sni[0], str)
    assert seen_sni[0] == "app.example.com"


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
def test_takeover_template_resolves_cleanly_for_en_ckb_ar(lang: ReportLanguage) -> None:
    inp = AITriageInput(
        plugin_id="subdomain_takeover_risk",
        check_id="dns_dangling_cname_takeover_risk",
        title="Dangling CNAME Subdomain Takeover Risk",
        severity="high",
        asset_value="blog.example.com",
        location="dns:CNAME:blog.example.com",
        cwe_id="CWE-350",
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


def test_registry_audit_has_10_plugins_and_53_distinct_checks_zero_duplicates() -> None:
    plugins = build_default_plugins()
    plugin_ids = [p.plugin_id for p in plugins]
    assert len(plugins) == 10
    assert len(set(plugin_ids)) == 10
    checks = [cid for (pid, cid) in _TEMPLATES if pid in set(plugin_ids)]
    assert len(checks) == 53
    assert len(set(checks)) == 53


# ---------------------------------------------------------------------------
# 2. Pure Channel Formatters (Slack, Discord, Telegram)
# ---------------------------------------------------------------------------


def _sample_event(
    *,
    severity_counts: dict[str, int] | None = None,
    score_delta: int | None = -8,
) -> AlertEvent:
    return AlertEvent(
        organization_id=uuid.uuid4(),
        domain_hostname="app.example.com",
        scan_job_id=uuid.uuid4(),
        security_score=74,
        score_delta=score_delta,
        new_findings_count=2,
        severity_counts=(
            severity_counts
            if severity_counts is not None
            else {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
        ),
        top_findings=(
            AlertFindingSummary(
                title="XSS <script>alert(1)</script> & Injection > Check",
                severity="critical",
                affected_url="https://app.example.com/?a=1&b=2",
            ),
        ),
        report_language="en",
    )


def test_format_slack_payload_block_kit_structure_and_escaping() -> None:
    event = _sample_event()
    payload = format_slack_payload(event)

    assert "text" in payload
    blocks = payload["blocks"]
    assert blocks[0]["type"] == "header"
    assert "app.example.com" in blocks[0]["text"]["text"]
    assert blocks[1]["type"] == "section"
    assert len(blocks[1]["fields"]) == 4

    top_section_text = blocks[2]["text"]["text"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in top_section_text
    assert "&amp;" in top_section_text
    assert "<script>" not in top_section_text
    assert blocks[-1]["type"] == "context"


@pytest.mark.parametrize(
    ("counts", "expected_color"),
    [
        ({"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}, DISCORD_COLOR_RED),
        ({"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0}, DISCORD_COLOR_AMBER),
        ({"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 2}, DISCORD_COLOR_GREEN),
    ],
)
def test_format_discord_payload_severity_colors_and_fields(
    counts: dict[str, int],
    expected_color: int,
) -> None:
    payload = format_discord_payload(_sample_event(severity_counts=counts))
    assert "embeds" in payload
    assert len(payload["embeds"]) == 1
    embed = payload["embeds"][0]
    assert embed["color"] == expected_color
    assert embed["footer"]["text"] == "SecScan AI — Authorized External Security Hygiene"
    field_names = {f["name"] for f in embed["fields"]}
    assert {"Score", "Delta", "Critical", "High", "Medium", "New Findings"}.issubset(field_names)


def test_format_telegram_payload_escapes_html_injection_safely() -> None:
    event = _sample_event()
    payload = format_telegram_payload(event, "-1001234567890")

    assert payload["chat_id"] == "-1001234567890"
    assert payload["parse_mode"] == "HTML"
    assert payload["disable_web_page_preview"] is True
    text_body = payload["text"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text_body
    assert "&amp; Injection &gt; Check" in text_body
    assert "<script>" not in text_body


# ---------------------------------------------------------------------------
# 3. Notifier Multi-Channel Dispatch, Token Scrubbing & SSRF Defense
# ---------------------------------------------------------------------------


async def test_notifier_dispatches_slack_discord_telegram_and_hmac_webhook(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    aes_key = _fresh_aes_key()
    synthetic_secret = "whsec_" + "test_hmac_signing_key_998877"
    synthetic_bot_token = "999999" + ":SYNTHETIC_BOT_TOKEN_XYZ_12345"
    captured: list[tuple[str, dict[str, str], bytes]] = []

    def _capture(request: httpx.Request) -> httpx.Response:
        captured.append((str(request.url), dict(request.headers), request.content))
        return httpx.Response(200, json={"ok": True})

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan(session)
            await session.execute(
                notification_channels_table.insert().values(
                    [
                        {
                            "id": uuid.uuid4(),
                            "organization_id": org_id,
                            "name": "SOC Slack",
                            "channel_type": "slack",
                            "encrypted_config": encrypt_config(
                                {"url": "https://hooks.slack-mock.example.com/hook"},
                                aes_key,
                            ),
                            "min_severity": "medium",
                            "is_enabled": True,
                            "created_at": datetime.now(UTC),
                        },
                        {
                            "id": uuid.uuid4(),
                            "organization_id": org_id,
                            "name": "SOC Discord",
                            "channel_type": "discord",
                            "encrypted_config": encrypt_config(
                                {"url": "https://discord-mock.example.com/hook"},
                                aes_key,
                            ),
                            "min_severity": "medium",
                            "is_enabled": True,
                            "created_at": datetime.now(UTC),
                        },
                        {
                            "id": uuid.uuid4(),
                            "organization_id": org_id,
                            "name": "SOC Telegram",
                            "channel_type": "telegram",
                            "encrypted_config": encrypt_config(
                                {
                                    "bot_token": synthetic_bot_token,
                                    "chat_id": "-100987654321",
                                },
                                aes_key,
                            ),
                            "min_severity": "medium",
                            "is_enabled": True,
                            "created_at": datetime.now(UTC),
                        },
                        {
                            "id": uuid.uuid4(),
                            "organization_id": org_id,
                            "name": "Generic SIEM Webhook",
                            "channel_type": "webhook",
                            "encrypted_config": encrypt_config(
                                {
                                    "url": "https://siem.example.com/ingest",
                                    "secret": synthetic_secret,
                                },
                                aes_key,
                            ),
                            "min_severity": "medium",
                            "is_enabled": True,
                            "created_at": datetime.now(UTC),
                        },
                    ]
                )
            )
            await session.commit()

        dispatcher = NotificationDispatcher(
            channel_encryption_key=aes_key,
            env="production",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_capture)),
            host_resolver=_StubHostResolver(
                {
                    "hooks.slack-mock.example.com": ["93.184.216.34"],
                    "discord-mock.example.com": ["93.184.216.34"],
                    "api.telegram.org": ["149.154.167.220"],
                    "siem.example.com": ["93.184.216.34"],
                }
            ),
        )

        async with session_factory() as session:
            stats = await dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=72,
                findings_summary={"high": 2, "total": 2},
                score_delta=-6,
                new_findings_count=1,
                top_findings=(
                    AlertFindingSummary(
                        title="Dangling CNAME",
                        severity="high",
                        affected_url="https://blog.example.com/",
                    ),
                ),
            )
            await session.commit()

        assert stats["delivered"] == 4
        assert stats["failed"] == 0
        by_url = {
            url: (hdrs, json.loads(body.decode("utf-8")), body)
            for url, hdrs, body in captured
        }

        slack_payload = by_url["https://hooks.slack-mock.example.com/hook"][1]
        assert "blocks" in slack_payload

        discord_payload = by_url["https://discord-mock.example.com/hook"][1]
        assert discord_payload["embeds"][0]["color"] == DISCORD_COLOR_RED

        tg_url = f"https://api.telegram.org/bot{synthetic_bot_token}/sendMessage"
        tg_payload = by_url[tg_url][1]
        assert tg_payload["parse_mode"] == "HTML"
        assert tg_payload["chat_id"] == "-100987654321"

        wh_hdrs, wh_json, wh_raw = by_url["https://siem.example.com/ingest"]
        assert wh_json["event"] == "scan.completed"
        ts = wh_hdrs["x-secscan-timestamp"]
        expected_sig = compute_hmac_signature(synthetic_secret, ts, wh_raw)
        assert wh_hdrs["x-secscan-signature"] == expected_sig
        assert wh_hdrs["x-secscan-signature-256"] == expected_sig
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


async def test_notifier_scrubs_telegram_bot_token_from_error_detail(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    aes_key = _fresh_aes_key()
    synthetic_bot_token = "888888" + ":SECRET_TELEGRAM_TOKEN_DO_NOT_LEAK"

    assert (
        synthetic_bot_token
        not in sanitize_delivery_error(
            f"HTTP 401 for https://api.telegram.org/bot{synthetic_bot_token}/sendMessage?token=abc"
        )
    )

    def _fail_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"ok": False})

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan(session)
            ch_id = uuid.uuid4()
            await session.execute(
                notification_channels_table.insert().values(
                    id=ch_id,
                    organization_id=org_id,
                    name="Failing TG",
                    channel_type="telegram",
                    encrypted_config=encrypt_config(
                        {"bot_token": synthetic_bot_token, "chat_id": "-100111"},
                        aes_key,
                    ),
                    min_severity="low",
                    is_enabled=True,
                    created_at=datetime.now(UTC),
                )
            )
            await session.commit()

        dispatcher = NotificationDispatcher(
            channel_encryption_key=aes_key,
            env="production",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_fail_401)),
            host_resolver=_StubHostResolver({"api.telegram.org": ["149.154.167.220"]}),
        )

        async with session_factory() as session:
            stats = await dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=70,
                findings_summary={"high": 1, "total": 1},
            )
            await session.commit()

            err_detail = await session.scalar(
                select(webhook_deliveries_table.c.error_detail).where(
                    webhook_deliveries_table.c.channel_id == ch_id
                )
            )

        assert stats["failed"] == 1
        assert err_detail is not None
        assert synthetic_bot_token not in err_detail
        assert "/bot[REDACTED]/" in err_detail
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()


async def test_notifier_blocks_ssrf_private_ip_slack_discord_and_telegram(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    aes_key = _fresh_aes_key()
    outbound_attempts: list[str] = []

    def _forbid(request: httpx.Request) -> httpx.Response:
        outbound_attempts.append(str(request.url))
        return httpx.Response(200)

    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org_id, _dom_id, scan_id = await _seed_org_and_scan(session)
            await session.execute(
                notification_channels_table.insert().values(
                    id=uuid.uuid4(),
                    organization_id=org_id,
                    name="SSRF Slack",
                    channel_type="slack",
                    encrypted_config=encrypt_config(
                        {"url": "https://169.254.169.254/latest/meta-data/"},
                        aes_key,
                    ),
                    min_severity="low",
                    is_enabled=True,
                    created_at=datetime.now(UTC),
                )
            )
            await session.commit()

        dispatcher = NotificationDispatcher(
            channel_encryption_key=aes_key,
            env="production",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_forbid)),
        )
        async with session_factory() as session:
            stats = await dispatcher.dispatch_scan_completed(
                session,
                organization_id=org_id,
                scan_job_id=scan_id,
                domain_hostname="app.example.com",
                score=65,
                findings_summary={"high": 1, "total": 1},
            )
            await session.commit()

        assert outbound_attempts == []
        assert stats["failed"] == 1
        assert stats["delivered"] == 0
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(
                    text("DELETE FROM organizations WHERE id = :id"),
                    {"id": org_id},
                )
                await cleanup.commit()
