"""Comprehensive unit & Postgres persistence tests for TlsDeepAuditPlugin (Build #17)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai.base import AITriageInput, AITriageResult, ReportLanguage
from scanner_worker.ai.templates import _TEMPLATES, build_deterministic_fallback
from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import DiscoveredAsset, PluginContext
from scanner_worker.db import (
    assets_table,
    create_worker_engine,
    create_worker_session_factory,
)
from scanner_worker.diff_engine import persist_scan_results
from scanner_worker.plugins import (
    TlsDeepAuditPlugin,
    TlsHandshakeSnapshot,
    build_default_plugins,
    hostname_matches_san,
)
from scanner_worker.worker import _merge_discovered_assets

_FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


class _StubTlsInspector:
    def __init__(self, snapshots: dict[str, TlsHandshakeSnapshot | None]) -> None:
        self._snapshots = snapshots
        self.calls: list[tuple[str, str, int]] = []

    async def inspect_host(
        self,
        hostname: str,
        pinned_ip: str,
        port: int = 443,
    ) -> TlsHandshakeSnapshot | None:
        self.calls.append((hostname, pinned_ip, port))
        return self._snapshots.get(hostname)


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
        discovered_hosts=discovered_hosts if discovered_hosts is not None else [hostname],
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
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


# ---------------------------------------------------------------------------
# 1. Certificate Expiry Tiers & Healthy Zero-Finding Baseline
# ---------------------------------------------------------------------------


async def test_tls_expired_certificate_emits_critical_finding() -> None:
    snap = TlsHandshakeSnapshot(
        hostname="example.com",
        protocol_version="TLSv1.3",
        issuer_cn="Let's Encrypt E5",
        subject_cn="example.com",
        not_after=_FIXED_NOW - timedelta(days=5),
        san_dns_names=("example.com",),
    )
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    ctx = _make_ctx("example.com")
    res = await plugin.run(ctx)

    assert res.status == "ok"
    assert len(res.findings) == 1
    assert res.findings[0].check_id == "tls_cert_expired"
    assert res.findings[0].severity == "critical"
    assert res.findings[0].cwe_id == "CWE-295"
    assert ctx.tls_metadata_map["example.com"] == ("Let's Encrypt E5", snap.not_after)


async def test_tls_expiring_critical_within_7_days_emits_high() -> None:
    snap = TlsHandshakeSnapshot(
        hostname="example.com",
        protocol_version="TLSv1.3",
        issuer_cn="DigiCert TLS RSA",
        subject_cn="example.com",
        not_after=_FIXED_NOW + timedelta(days=3),
        san_dns_names=("example.com",),
    )
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    res = await plugin.run(_make_ctx("example.com"))

    assert len(res.findings) == 1
    assert res.findings[0].check_id == "tls_cert_expiring_critical"
    assert res.findings[0].severity == "high"
    assert res.findings[0].cwe_id == "CWE-295"


async def test_tls_expiring_soon_within_30_days_emits_medium() -> None:
    snap = TlsHandshakeSnapshot(
        hostname="example.com",
        protocol_version="TLSv1.2",
        issuer_cn="ZeroSSL ECC",
        subject_cn="example.com",
        not_after=_FIXED_NOW + timedelta(days=20),
        san_dns_names=("example.com",),
    )
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    res = await plugin.run(_make_ctx("example.com"))

    assert len(res.findings) == 1
    assert res.findings[0].check_id == "tls_cert_expiring_soon"
    assert res.findings[0].severity == "medium"
    assert res.findings[0].cwe_id == "CWE-295"


async def test_tls_healthy_certificate_emits_zero_findings_and_records_metadata() -> None:
    expiry = _FIXED_NOW + timedelta(days=90)
    snap = TlsHandshakeSnapshot(
        hostname="example.com",
        protocol_version="TLSv1.3",
        issuer_cn="Google Trust Services WE1",
        subject_cn="example.com",
        not_after=expiry,
        san_dns_names=("example.com", "*.example.com"),
    )
    ctx = _make_ctx("example.com")
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    res = await plugin.run(ctx)

    assert res.status == "ok"
    assert res.findings == ()
    assert ctx.tls_metadata_map["example.com"] == ("Google Trust Services WE1", expiry)


# ---------------------------------------------------------------------------
# 2. Protocol Deprecation Checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("protocol", "expect_finding"),
    [
        ("TLSv1", True),
        ("TLSv1.1", True),
        ("TLSv1.2", False),
        ("TLSv1.3", False),
    ],
)
async def test_tls_protocol_version_check(protocol: str, expect_finding: bool) -> None:
    snap = TlsHandshakeSnapshot(
        hostname="example.com",
        protocol_version=protocol,
        issuer_cn="Let's Encrypt",
        subject_cn="example.com",
        not_after=_FIXED_NOW + timedelta(days=60),
        san_dns_names=("example.com",),
    )
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    res = await plugin.run(_make_ctx("example.com"))

    proto_findings = [f for f in res.findings if f.check_id == "tls_protocol_deprecated"]
    if expect_finding:
        assert len(proto_findings) == 1
        assert proto_findings[0].severity == "high"
        assert proto_findings[0].cwe_id == "CWE-327"
    else:
        assert proto_findings == []


# ---------------------------------------------------------------------------
# 3. RFC 6125 Hostname / SAN Wildcard Matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("hostname", "sans", "subject_cn", "expected"),
    [
        ("api.example.com", ("api.example.com",), None, True),
        ("api.example.com", ("*.example.com",), None, True),
        ("example.com", ("*.example.com",), None, False),
        ("a.b.example.com", ("*.example.com",), None, False),
        ("api.example.com", (), "api.example.com", True),
        ("api.example.com", ("other.example.com",), "api.example.com", False),
        ("api.example.com", ("different.org",), None, False),
    ],
)
def test_hostname_matches_san_rfc6125_rules(
    hostname: str,
    sans: tuple[str, ...],
    subject_cn: str | None,
    expected: bool,
) -> None:
    assert hostname_matches_san(hostname, sans, subject_cn) is expected


async def test_tls_san_mismatch_emits_high_finding() -> None:
    snap = TlsHandshakeSnapshot(
        hostname="portal.example.com",
        protocol_version="TLSv1.3",
        issuer_cn="Let's Encrypt",
        subject_cn="unrelated.otherdomain.net",
        not_after=_FIXED_NOW + timedelta(days=75),
        san_dns_names=("unrelated.otherdomain.net",),
    )
    plugin = TlsDeepAuditPlugin(
        inspector=_StubTlsInspector({"portal.example.com": snap}),
        now_fn=lambda: _FIXED_NOW,
    )
    res = await plugin.run(_make_ctx("portal.example.com"))

    assert len(res.findings) == 1
    assert res.findings[0].check_id == "tls_san_hostname_mismatch"
    assert res.findings[0].severity == "high"
    assert res.findings[0].cwe_id == "CWE-297"


# ---------------------------------------------------------------------------
# 4. Safe Skipping (mock-target, Unreachable Host, SSRF Private Subdomain)
# ---------------------------------------------------------------------------


async def test_tls_plugin_skips_single_label_mock_target() -> None:
    inspector = _StubTlsInspector({})
    plugin = TlsDeepAuditPlugin(inspector=inspector, now_fn=lambda: _FIXED_NOW)
    res = await plugin.run(_make_ctx("mock-target", discovered_hosts=["mock-target"]))

    assert res.status == "ok"
    assert res.findings == ()
    assert inspector.calls == []


async def test_tls_plugin_handles_unreachable_non_tls_host_gracefully() -> None:
    inspector = _StubTlsInspector({"offline.example.com": None})
    plugin = TlsDeepAuditPlugin(inspector=inspector, now_fn=lambda: _FIXED_NOW)
    res = await plugin.run(_make_ctx("offline.example.com"))

    assert res.status == "ok"
    assert res.error is None
    assert res.findings == ()


async def test_tls_plugin_blocks_ssrf_private_subdomain_without_connecting() -> None:
    inspector = _StubTlsInspector({})
    resolver = _StubHostResolver({"internal.example.com": ["169.254.169.254"]})
    plugin = TlsDeepAuditPlugin(
        inspector=inspector,
        host_resolver=resolver,
        now_fn=lambda: _FIXED_NOW,
    )
    ctx = _make_ctx("example.com", discovered_hosts=["internal.example.com", "example.com"])
    await plugin.run(ctx)

    inspected_hosts = [call[0] for call in inspector.calls]
    assert "internal.example.com" not in inspected_hosts
    assert inspected_hosts == ["example.com"]


# ---------------------------------------------------------------------------
# 5. End-to-End Persistence: ctx.tls_metadata_map -> assets.tls_issuer & tls_expires_at
# ---------------------------------------------------------------------------


async def test_e2e_tls_metadata_persists_to_assets_table(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)
    expiry = _FIXED_NOW + timedelta(days=45)
    root_host = f"tls-{org_id.hex[:8]}.example.com"
    sub_host = f"api.{root_host}"

    async with session_factory() as session:
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": org_id, "name": "TLS Persist Org", "slug": f"tls-{org_id.hex[:8]}"},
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
                "host": root_host,
                "tok": f"secscan-verify={'c' * 64}",
                "now": now,
                "exp": now + timedelta(days=90),
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'running')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()

    try:
        ctx = PluginContext(
            scan_job_id=scan_id,
            organization_id=org_id,
            domain_id=domain_id,
            hostname=root_host,
            resolved_ips=("93.184.216.34",),
            discovered_hosts=[root_host, sub_host],
        )
        inspector = _StubTlsInspector(
            {
                root_host: TlsHandshakeSnapshot(
                    hostname=root_host,
                    protocol_version="TLSv1.3",
                    issuer_cn="Let's Encrypt R10",
                    subject_cn=root_host,
                    not_after=expiry,
                    san_dns_names=(root_host,),
                ),
                sub_host: TlsHandshakeSnapshot(
                    hostname=sub_host,
                    protocol_version="TLSv1.3",
                    issuer_cn="DigiCert Global G2",
                    subject_cn=sub_host,
                    not_after=expiry + timedelta(days=10),
                    san_dns_names=(sub_host,),
                ),
            }
        )
        plugin = TlsDeepAuditPlugin(
            inspector=inspector,
            host_resolver=_StubHostResolver({sub_host: ["93.184.216.34"]}),
            now_fn=lambda: _FIXED_NOW,
        )
        await plugin.run(ctx)

        merged = _merge_discovered_assets(
            [
                DiscoveredAsset(
                    asset_type="http_service",
                    value=f"https://{root_host}",
                    ip_addresses=("93.184.216.34",),
                    ports=(443,),
                )
            ],
            discovered_hosts=ctx.discovered_hosts,
            root_hostname=root_host,
            tech_stack_map={},
            tls_metadata_map=ctx.tls_metadata_map,
        )

        async with session_factory() as session:
            await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan_id,
                assets=merged,
                findings=[],
                is_complete_scan=True,
            )
            await session.commit()

            rows = (
                await session.execute(
                    select(
                        assets_table.c.value,
                        assets_table.c.tls_issuer,
                        assets_table.c.tls_expires_at,
                    ).where(
                        assets_table.c.organization_id == org_id,
                        assets_table.c.domain_id == domain_id,
                    )
                )
            ).all()

        by_val = {row.value: (row.tls_issuer, row.tls_expires_at) for row in rows}
        assert by_val[f"https://{root_host}"] == ("Let's Encrypt R10", expiry)
        assert by_val[sub_host] == ("DigiCert Global G2", expiry + timedelta(days=10))
    finally:
        async with session_factory() as cleanup:
            await cleanup.execute(
                text("DELETE FROM organizations WHERE id = :id"),
                {"id": org_id},
            )
            await cleanup.commit()


# ---------------------------------------------------------------------------
# 6. Localized en/ckb/ar Templates & 8-Plugin / 36-Check Registry Audit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
@pytest.mark.parametrize(
    "check_id",
    [
        "tls_cert_expired",
        "tls_cert_expiring_critical",
        "tls_cert_expiring_soon",
        "tls_protocol_deprecated",
        "tls_san_hostname_mismatch",
    ],
)
def test_tls_deep_audit_templates_resolve_cleanly_for_en_ckb_ar(
    lang: ReportLanguage,
    check_id: str,
) -> None:
    inp = AITriageInput(
        plugin_id="tls_deep_audit",
        check_id=check_id,
        title=f"Finding {check_id}",
        severity="high",
        asset_value="https://example.com",
        location="https://example.com:443",
        cwe_id="CWE-295",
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


def test_registry_audit_has_10_plugins_and_49_distinct_checks_zero_duplicates() -> None:
    plugins = build_default_plugins()
    plugin_ids = [p.plugin_id for p in plugins]
    assert len(plugins) == 10
    assert len(set(plugin_ids)) == 10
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
    checks = [cid for (pid, cid) in _TEMPLATES if pid in set(plugin_ids)]
    assert len(checks) == 49
    assert len(set(checks)) == 49
