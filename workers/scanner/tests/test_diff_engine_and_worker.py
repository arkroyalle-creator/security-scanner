"""Live Postgres diff-engine lifecycle tests and live mock-target E2E run_scan_job tests."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import DiscoveredAsset, UnifiedFinding
from scanner_worker.db import (
    assets_table,
    create_worker_engine,
    create_worker_session_factory,
    finding_events_table,
    findings_table,
    scan_jobs_table,
)
from scanner_worker.diff_engine import persist_scan_results
from scanner_worker.worker import build_default_plugins, run_scan_job


class _StubPrivateResolver:
    async def resolve_ips(self, hostname: str) -> list[str]:
        return ["169.254.169.254"]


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


async def _seed_org_domain_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    hostname: str,
    is_verified: bool = True,
    expires_delta: timedelta | None = timedelta(days=90),
    scan_status: str = "queued",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)
    expires_at = (now + expires_delta) if expires_delta is not None else None

    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO organizations (id, name, slug) "
                "VALUES (:id, :name, :slug)"
            ),
            {"id": org_id, "name": "Worker Test Org", "slug": f"worker-{org_id.hex[:10]}"},
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "is_verified, verified_at, verification_expires_at) "
                "VALUES (:id, :org_id, :hostname, :token, :verified, :verified_at, :expires_at)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "hostname": hostname,
                "token": f"secscan-verify={'f' * 64}",
                "verified": is_verified,
                "verified_at": now if is_verified else None,
                "expires_at": expires_at,
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', :status)"
            ),
            {
                "id": scan_id,
                "org_id": org_id,
                "domain_id": domain_id,
                "status": scan_status,
            },
        )
        await session.commit()
    return (org_id, domain_id, scan_id)


async def _create_extra_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_id: uuid.UUID,
    domain_id: uuid.UUID,
) -> uuid.UUID:
    scan_id = uuid.uuid4()
    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'running')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()
    return scan_id


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
        await session.commit()


def _make_finding(check_id: str, title: str, severity: str = "medium") -> UnifiedFinding:
    return UnifiedFinding(
        plugin_id="passive_http_hygiene",
        check_id=check_id,
        asset_value="https://diff.example.com",
        location="https://diff.example.com/",
        title=title,
        severity=severity,  # type: ignore[arg-type]
        cvss_score=Decimal("5.3"),
        cwe_id="CWE-693",
        evidence={"check": check_id},
        remediation_summary="Apply hardening.",
    )


async def test_diff_engine_full_lifecycle_and_partial_scan_protection(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, domain_id, scan1_id = await _seed_org_domain_scan(
        session_factory,
        hostname=f"diff-{uuid.uuid4().hex[:8]}.example.com",
    )
    try:
        asset = DiscoveredAsset(
            asset_type="http_service",
            value="https://diff.example.com",
            ip_addresses=("93.184.216.34",),
            ports=(443,),
            tech_stack=("nginx",),
        )
        f_csp = _make_finding("missing_csp", "Missing CSP")
        f_hsts = _make_finding("missing_hsts", "Missing HSTS")

        # Scan 1: both findings detected.
        async with session_factory() as session:
            s1 = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan1_id,
                assets=[asset],
                findings=[f_csp, f_hsts],
                is_complete_scan=True,
            )
            await session.commit()
        assert s1["detected"] == 2
        assert s1["assets_upserted"] == 1

        # Human acknowledges f_hsts; repeat scan MUST preserve acknowledged status.
        async with session_factory() as session:
            await session.execute(
                update(findings_table)
                .where(
                    findings_table.c.organization_id == org_id,
                    findings_table.c.fingerprint == f_hsts.fingerprint(),
                )
                .values(status="acknowledged")
            )
            await session.commit()

        scan2_id = await _create_extra_scan(session_factory, org_id=org_id, domain_id=domain_id)
        async with session_factory() as session:
            s2 = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan2_id,
                assets=[asset],
                findings=[f_csp, f_hsts],
                is_complete_scan=True,
            )
            await session.commit()
            hsts_status = await session.scalar(
                select(findings_table.c.status).where(
                    findings_table.c.organization_id == org_id,
                    findings_table.c.fingerprint == f_hsts.fingerprint(),
                )
            )
        assert s2["persisting"] == 2
        assert hsts_status == "acknowledged"

        # Partial scan with empty findings MUST NOT auto-resolve open f_csp.
        scan3_id = await _create_extra_scan(session_factory, org_id=org_id, domain_id=domain_id)
        async with session_factory() as session:
            s3 = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan3_id,
                assets=[],
                findings=[],
                is_complete_scan=False,
            )
            await session.commit()
            csp_status_after_partial = await session.scalar(
                select(findings_table.c.status).where(
                    findings_table.c.organization_id == org_id,
                    findings_table.c.fingerprint == f_csp.fingerprint(),
                )
            )
        assert s3["resolved"] == 0
        assert csp_status_after_partial == "open"

        # Complete clean scan resolves open f_csp -> fixed (does NOT touch acknowledged f_hsts).
        scan4_id = await _create_extra_scan(session_factory, org_id=org_id, domain_id=domain_id)
        async with session_factory() as session:
            s4 = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan4_id,
                assets=[asset],
                findings=[],
                is_complete_scan=True,
            )
            await session.commit()
            csp_status_fixed = await session.scalar(
                select(findings_table.c.status).where(
                    findings_table.c.organization_id == org_id,
                    findings_table.c.fingerprint == f_csp.fingerprint(),
                )
            )
        assert s4["resolved"] == 1
        assert csp_status_fixed == "fixed"

        # Finding returns on Scan 5 -> reopened!
        scan5_id = await _create_extra_scan(session_factory, org_id=org_id, domain_id=domain_id)
        async with session_factory() as session:
            s5 = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan5_id,
                assets=[asset],
                findings=[f_csp],
                is_complete_scan=True,
            )
            await session.commit()
            events = [
                str(r[0])
                for r in (
                    await session.execute(
                        select(finding_events_table.c.event_type)
                        .where(finding_events_table.c.organization_id == org_id)
                        .order_by(finding_events_table.c.created_at.asc())
                    )
                ).all()
            ]
        assert s5["reopened"] == 1
        assert events == ["detected", "detected", "resolved", "reopened"]
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_worker_enforces_inv01_and_ssrf_and_skips_cancelled(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    org_unv, dom_unv, scan_unv = await _seed_org_domain_scan(
        session_factory,
        hostname=f"unv-{uuid.uuid4().hex[:8]}.example.com",
        is_verified=False,
    )
    org_ssrf, dom_ssrf, scan_ssrf = await _seed_org_domain_scan(
        session_factory,
        hostname=f"rebind-{uuid.uuid4().hex[:8]}.example.com",
        is_verified=True,
    )
    org_can, dom_can, scan_can = await _seed_org_domain_scan(
        session_factory,
        hostname=f"cancel-{uuid.uuid4().hex[:8]}.example.com",
        is_verified=True,
        scan_status="cancelled",
    )

    try:
        ctx_base: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": build_default_plugins(),
        }

        res_unv = await run_scan_job(
            ctx_base,
            scan_job_id=str(scan_unv),
            organization_id=str(org_unv),
            domain_id=str(dom_unv),
        )
        assert res_unv["status"] == "failed"
        assert res_unv["error_code"] == "DOMAIN_NOT_VERIFIED"

        res_ssrf = await run_scan_job(
            {**ctx_base, "host_resolver": _StubPrivateResolver()},
            scan_job_id=str(scan_ssrf),
            organization_id=str(org_ssrf),
            domain_id=str(dom_ssrf),
        )
        assert res_ssrf["status"] == "failed"
        assert res_ssrf["error_code"] == "SSRF_BLOCKED"

        res_can = await run_scan_job(
            ctx_base,
            scan_job_id=str(scan_can),
            organization_id=str(org_can),
            domain_id=str(dom_can),
        )
        assert res_can["status"] == "cancelled"
    finally:
        await _cleanup_org(session_factory, org_unv)
        await _cleanup_org(session_factory, org_ssrf)
        await _cleanup_org(session_factory, org_can)


async def test_run_scan_job_end_to_end_against_live_mock_target(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Execute full ARQ task function against live http://mock-target:8080 inside Docker."""
    settings = get_worker_settings()
    org_id, domain_id, scan_id = await _seed_org_domain_scan(
        session_factory,
        hostname="mock-target",
        is_verified=True,
    )

    try:
        worker_ctx: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": build_default_plugins(),
        }
        outcome = await run_scan_job(
            worker_ctx,
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )

        assert outcome["status"] == "completed"
        assert 0 <= outcome["score"] < 100

        async with session_factory() as session:
            job_row = (
                await session.execute(
                    select(
                        scan_jobs_table.c.status,
                        scan_jobs_table.c.score,
                        scan_jobs_table.c.findings_summary,
                        scan_jobs_table.c.completed_at,
                    ).where(scan_jobs_table.c.id == scan_id)
                )
            ).one()
            assert job_row.status == "completed"
            assert job_row.score == outcome["score"]
            assert job_row.completed_at is not None
            assert job_row.findings_summary["total"] >= 5

            asset_rows = (
                await session.execute(
                    select(assets_table.c.asset_type, assets_table.c.value).where(
                        assets_table.c.organization_id == org_id,
                        assets_table.c.domain_id == domain_id,
                    )
                )
            ).all()
            asset_set = {(row.asset_type, row.value) for row in asset_rows}
            assert ("http_service", "http://mock-target:8080") in asset_set
            assert ("api_endpoint", "http://mock-target:8080/openapi.json") in asset_set

            finding_rows = (
                await session.execute(
                    select(
                        findings_table.c.title,
                        findings_table.c.severity,
                        findings_table.c.evidence,
                    ).where(
                        findings_table.c.organization_id == org_id,
                        findings_table.c.domain_id == domain_id,
                    )
                )
            ).all()
            assert len(finding_rows) >= 5
            # Raw cookie secret MUST be redacted and never persisted in evidence JSONB.
            for row in finding_rows:
                assert "demo_session_value" not in str(row.evidence)

            event_rows = (
                await session.execute(
                    select(finding_events_table.c.event_type).where(
                        finding_events_table.c.organization_id == org_id,
                        finding_events_table.c.scan_job_id == scan_id,
                    )
                )
            ).all()
            assert len(event_rows) == len(finding_rows)
            assert all(row.event_type == "detected" for row in event_rows)
    finally:
        await _cleanup_org(session_factory, org_id)
