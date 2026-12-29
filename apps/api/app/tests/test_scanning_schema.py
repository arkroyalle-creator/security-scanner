"""Database integration tests for migration 0003 scanning, findings, and public scan tables."""

import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import get_settings
from app.models import (
    AITriageCache,
    Asset,
    Domain,
    Finding,
    FindingEvent,
    Organization,
    PublicInstantScan,
    ScanJob,
    ScanReport,
)


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def _create_org_and_domain(
    session: AsyncSession,
) -> tuple[Organization, Domain]:
    org = Organization(name="Schema Test Org", slug=f"schema-{uuid.uuid4().hex[:10]}")
    session.add(org)
    await session.flush()

    domain = Domain(
        organization_id=org.id,
        hostname=f"target-{uuid.uuid4().hex[:8]}.example.com",
        verification_token=f"secscan-verify={'a' * 64}",
    )
    session.add(domain)
    await session.flush()
    return (org, domain)


async def test_all_seven_scanning_tables_crud_and_scan_jobs_trigger(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None
    cache_key = f"cache-{uuid.uuid4().hex}"
    public_scan_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id

            scan_job = ScanJob(
                organization_id=org.id,
                domain_id=domain.id,
                trigger_type="manual",
                status="queued",
                score=88,
                findings_summary={"high": 1, "low": 2},
            )
            session.add(scan_job)
            await session.flush()

            asset = Asset(
                organization_id=org.id,
                domain_id=domain.id,
                asset_type="http_service",
                value=f"https://{domain.hostname}",
                ip_addresses=["93.184.216.34"],
                ports=[443],
                tech_stack=["nginx", "fastapi"],
            )
            session.add(asset)
            await session.flush()

            fingerprint = hashlib.sha256(f"{domain.id}|hsts".encode()).hexdigest()
            finding = Finding(
                organization_id=org.id,
                domain_id=domain.id,
                asset_id=asset.id,
                first_scan_id=scan_job.id,
                last_scan_id=scan_job.id,
                fingerprint=fingerprint,
                plugin_id="passive_headers",
                title="Missing HSTS Header",
                severity="medium",
                cvss_score=Decimal("5.3"),
                cwe_id="CWE-319",
                owasp_category="A05:2021",
                evidence={"header": "Strict-Transport-Security"},
            )
            session.add(finding)
            await session.flush()

            event = FindingEvent(
                organization_id=org.id,
                finding_id=finding.id,
                scan_job_id=scan_job.id,
                event_type="detected",
                new_status="open",
                note="Initial detection",
            )
            report = ScanReport(
                organization_id=org.id,
                scan_job_id=scan_job.id,
                format="pdf",
                storage_key=f"reports/{org.id}/{scan_job.id}.pdf",
                sha256_hash="0" * 64,
                file_size_bytes=20480,
            )
            ai_cache = AITriageCache(
                cache_key=cache_key,
                template_id="missing_hsts",
                normalized_hash="1" * 64,
                model_name="qwen2.5:7b-instruct",
                response_json={"summary": "Add HSTS header"},
                expires_at=datetime.now(UTC) + timedelta(days=30),
            )
            public_scan = PublicInstantScan(
                normalized_hostname="public-test.example.com",
                requester_ip_hash="2" * 64,
                score=95,
                grade="A+",
                checks_json=[{"check_id": "https_enforced", "status": "pass"}],
                duration_ms=420,
                expires_at=datetime.now(UTC) + timedelta(minutes=10),
            )
            session.add_all([event, report, ai_cache, public_scan])
            await session.flush()
            public_scan_id = public_scan.id
            scan_job_id = scan_job.id
            await session.commit()

        # Verify BEFORE UPDATE trigger updates scan_jobs.updated_at.
        async with session_factory() as session:
            old_ts = datetime.now(UTC) - timedelta(days=1)
            await session.execute(
                text("UPDATE scan_jobs SET updated_at = :ts WHERE id = :job_id"),
                {"ts": old_ts, "job_id": scan_job_id},
            )
            await session.commit()

        async with session_factory() as session:
            fetched_job = await session.get(ScanJob, scan_job_id)
            assert fetched_job is not None
            fetched_job.status = "completed"
            await session.commit()
            await session.refresh(fetched_job)
            assert fetched_job.status == "completed"
            assert fetched_job.updated_at > datetime.now(UTC) - timedelta(minutes=5)

            fetched_cache = await session.get(AITriageCache, cache_key)
            assert fetched_cache is not None
            assert fetched_cache.hit_count == 0

            fetched_public = await session.get(PublicInstantScan, public_scan_id)
            assert fetched_public is not None
            assert fetched_public.grade == "A+"
    finally:
        async with session_factory() as cleanup:
            if org_id is not None:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.execute(
                delete(AITriageCache).where(AITriageCache.cache_key == cache_key),
            )
            if public_scan_id is not None:
                await cleanup.execute(
                    delete(PublicInstantScan).where(PublicInstantScan.id == public_scan_id),
                )
            await cleanup.commit()


async def test_unique_constraints_on_assets_findings_and_reports(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id
            domain_id = domain.id

            scan_job = ScanJob(
                organization_id=org.id,
                domain_id=domain.id,
                trigger_type="scheduled",
            )
            session.add(scan_job)
            await session.flush()
            scan_job_id = scan_job.id

            session.add(
                Asset(
                    organization_id=org.id,
                    domain_id=domain.id,
                    asset_type="subdomain",
                    value="api.example.com",
                )
            )
            session.add(
                Finding(
                    organization_id=org.id,
                    domain_id=domain.id,
                    fingerprint="f" * 64,
                    plugin_id="nuclei",
                    title="Finding 1",
                    severity="high",
                )
            )
            session.add(
                ScanReport(
                    organization_id=org.id,
                    scan_job_id=scan_job.id,
                    format="json",
                    storage_key="reports/1.json",
                    sha256_hash="a" * 64,
                    file_size_bytes=1234,
                )
            )
            await session.commit()

        # Duplicate Asset -> uq_assets_org_domain_type_value
        async with session_factory() as session:
            session.add(
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="subdomain",
                    value="api.example.com",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Duplicate Finding -> uq_findings_org_domain_fingerprint
        async with session_factory() as session:
            session.add(
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint="f" * 64,
                    plugin_id="nuclei",
                    title="Duplicate Finding",
                    severity="high",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Duplicate ScanReport format for same job -> uq_scan_reports_job_format
        async with session_factory() as session:
            session.add(
                ScanReport(
                    organization_id=org_id,
                    scan_job_id=scan_job_id,
                    format="json",
                    storage_key="reports/2.json",
                    sha256_hash="b" * 64,
                    file_size_bytes=5678,
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()


async def test_check_constraints_reject_invalid_severities_scores_and_grades(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id
            domain_id = domain.id
            await session.commit()

        # Invalid ScanJob score > 100
        async with session_factory() as session:
            session.add(
                ScanJob(
                    organization_id=org_id,
                    domain_id=domain_id,
                    trigger_type="manual",
                    score=101,
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Invalid Finding severity
        async with session_factory() as session:
            session.add(
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint="c" * 64,
                    plugin_id="nuclei",
                    title="Invalid severity",
                    severity="catastrophic",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Invalid Finding cvss_score > 10.0
        async with session_factory() as session:
            session.add(
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint="d" * 64,
                    plugin_id="nuclei",
                    title="Invalid CVSS",
                    severity="high",
                    cvss_score=Decimal("10.5"),
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Invalid PublicInstantScan grade
        async with session_factory() as session:
            session.add(
                PublicInstantScan(
                    normalized_hostname="badgrade.example.com",
                    requester_ip_hash="e" * 64,
                    score=50,
                    grade="E",
                    checks_json=[],
                    duration_ms=100,
                    expires_at=datetime.now(UTC) + timedelta(minutes=5),
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()


async def test_fk_set_null_and_cascade_deletes_on_scanning_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id

            scan_job = ScanJob(
                organization_id=org.id,
                domain_id=domain.id,
                trigger_type="manual",
            )
            asset = Asset(
                organization_id=org.id,
                domain_id=domain.id,
                asset_type="http_service",
                value="https://cascade.example.com",
            )
            session.add_all([scan_job, asset])
            await session.flush()

            finding = Finding(
                organization_id=org.id,
                domain_id=domain.id,
                asset_id=asset.id,
                first_scan_id=scan_job.id,
                last_scan_id=scan_job.id,
                fingerprint="9" * 64,
                plugin_id="httpx",
                title="Set Null Test",
                severity="low",
            )
            session.add(finding)
            await session.flush()

            event = FindingEvent(
                organization_id=org.id,
                finding_id=finding.id,
                scan_job_id=scan_job.id,
                event_type="detected",
            )
            report = ScanReport(
                organization_id=org.id,
                scan_job_id=scan_job.id,
                format="csv",
                storage_key="reports/setnull.csv",
                sha256_hash="8" * 64,
                file_size_bytes=512,
            )
            session.add_all([event, report])
            await session.commit()

            asset_id = asset.id
            scan_job_id = scan_job.id
            finding_id = finding.id
            event_id = event.id
            report_id = report.id

        # Deleting Asset and ScanJob sets nullable FKs to NULL and cascades ScanReport.
        async with session_factory() as session:
            await session.execute(delete(Asset).where(Asset.id == asset_id))
            await session.execute(delete(ScanJob).where(ScanJob.id == scan_job_id))
            await session.commit()

        async with session_factory() as session:
            finding_after = await session.get(Finding, finding_id)
            assert finding_after is not None
            assert finding_after.asset_id is None
            assert finding_after.first_scan_id is None
            assert finding_after.last_scan_id is None

            event_after = await session.get(FindingEvent, event_id)
            assert event_after is not None
            assert event_after.scan_job_id is None

            assert await session.get(ScanReport, report_id) is None

        # Deleting Organization cascades Findings and FindingEvents.
        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()
            org_id = None

        async with session_factory() as session:
            remaining_findings = (
                await session.execute(select(Finding).where(Finding.id == finding_id))
            ).scalars().all()
            remaining_events = (
                await session.execute(select(FindingEvent).where(FindingEvent.id == event_id))
            ).scalars().all()
            assert remaining_findings == []
            assert remaining_events == []
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()


async def test_migration_0003_indexes_and_trigger_exist(db_engine: AsyncEngine) -> None:
    expected_indexes = {
        "idx_scan_jobs_org_created",
        "idx_scan_jobs_domain_status",
        "idx_scan_jobs_active",
        "idx_findings_org_severity_status",
        "idx_findings_domain_status",
        "idx_finding_events_finding_created",
        "idx_ai_triage_cache_expires",
        "idx_public_instant_scans_host_created",
    }
    async with db_engine.connect() as conn:
        rows = (
            await conn.execute(
                text("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
            )
        ).fetchall()
        present_indexes = {str(row[0]) for row in rows}
        assert expected_indexes.issubset(present_indexes)

        trigger_count = await conn.scalar(
            text(
                "SELECT COUNT(*) FROM pg_trigger "
                "WHERE NOT tgisinternal AND tgname = 'trg_scan_jobs_updated'"
            )
        )
        assert trigger_count == 1


@pytest.mark.parametrize(
    ("trigger_type", "status", "score"),
    [
        ("invalid_trigger", "queued", None),
        ("manual", "unknown_status", None),
        ("manual", "completed", -1),
    ],
)
async def test_scan_job_check_constraints_reject_invalid_values(
    session_factory: async_sessionmaker[AsyncSession],
    trigger_type: str,
    status: str,
    score: int | None,
) -> None:
    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id
            domain_id = domain.id
            await session.commit()

        async with session_factory() as session:
            session.add(
                ScanJob(
                    organization_id=org_id,
                    domain_id=domain_id,
                    trigger_type=trigger_type,
                    status=status,
                    score=score,
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()


async def test_asset_report_and_ai_cache_check_constraints_enforced(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None
    try:
        async with session_factory() as session:
            org, domain = await _create_org_and_domain(session)
            org_id = org.id
            domain_id = domain.id
            scan_job = ScanJob(organization_id=org.id, domain_id=domain.id, trigger_type="manual")
            session.add(scan_job)
            await session.flush()
            scan_job_id = scan_job.id
            await session.commit()

        # Invalid asset_type
        async with session_factory() as session:
            session.add(
                Asset(
                    organization_id=org_id,
                    domain_id=domain_id,
                    asset_type="ftp_server",
                    value="ftp.example.com",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Negative scan_report file_size_bytes
        async with session_factory() as session:
            session.add(
                ScanReport(
                    organization_id=org_id,
                    scan_job_id=scan_job_id,
                    format="pdf",
                    storage_key="reports/neg.pdf",
                    sha256_hash="0" * 64,
                    file_size_bytes=-10,
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # Negative ai_triage_cache hit_count
        async with session_factory() as session:
            session.add(
                AITriageCache(
                    cache_key=f"neg-{uuid.uuid4().hex}",
                    template_id="tpl",
                    normalized_hash="1" * 64,
                    model_name="gemini",
                    response_json={},
                    hit_count=-1,
                    expires_at=datetime.now(UTC) + timedelta(days=1),
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
