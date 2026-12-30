"""Red-Team Vector 9: PostgreSQL GUC RLS fail-closed & tenant isolation tests (INV-02)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import get_settings
from app.db.repositories import domain_repo, finding_repo, scan_repo
from app.db.session import set_tenant_rls_context
from app.models import Domain, Finding, Organization, ScanJob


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


async def _ensure_nobypassrls_role(session_factory: async_sessionmaker[AsyncSession]) -> None:
    async with session_factory() as admin_session:
        await admin_session.execute(
            text(
                "DO $$ BEGIN "
                "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_redteam_role') "
                "THEN CREATE ROLE app_rls_redteam_role NOLOGIN NOBYPASSRLS; "
                "END IF; END $$;"
            )
        )
        await admin_session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_redteam_role"))
        await admin_session.execute(
            text(
                "GRANT SELECT, INSERT, UPDATE, DELETE "
                "ON ALL TABLES IN SCHEMA public TO app_rls_redteam_role"
            )
        )
        await admin_session.commit()


async def _seed_org_graph(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, uuid.UUID]:
    now = datetime.now(UTC)
    async with session_factory() as session:
        org = Organization(
            name=f"RedTeam RLS {uuid.uuid4().hex[:6]}",
            slug=f"rt-rls-{uuid.uuid4().hex[:10]}",
        )
        session.add(org)
        await session.flush()

        domain = Domain(
            organization_id=org.id,
            hostname=f"rls-{uuid.uuid4().hex[:8]}.example.com",
            verification_token=f"secscan-verify={'a' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()

        scan = ScanJob(
            organization_id=org.id,
            domain_id=domain.id,
            trigger_type="manual",
            status="completed",
            score=85,
            findings_summary={"high": 1, "total": 1},
        )
        session.add(scan)
        await session.flush()

        finding = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{domain.hostname}/",
            plugin_id="passive_http_hygiene",
            title="RLS Isolation Sentinel Finding",
            severity="high",
            status="open",
            evidence={"sentinel": "tenant_private"},
        )
        session.add(finding)
        await session.commit()

        return {
            "org_id": org.id,
            "domain_id": domain.id,
            "scan_id": scan.id,
            "finding_id": finding.id,
        }


async def test_vector_09_rls_fails_closed_without_guc_and_blocks_cross_tenant_queries(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Raw repository & ORM queries without app.current_org_id or with wrong org return 0 rows."""
    await _ensure_nobypassrls_role(session_factory)
    org_ids: list[uuid.UUID] = []
    try:
        tenant_a = await _seed_org_graph(session_factory)
        tenant_b = await _seed_org_graph(session_factory)
        org_ids.extend([tenant_a["org_id"], tenant_b["org_id"]])

        # 1. NO app.current_org_id GUC set -> MUST fail closed (0 rows across all repos/tables).
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_rls_redteam_role"))
            assert await domain_repo.list_domains(sess, tenant_a["org_id"]) == []
            assert await scan_repo.list_scan_jobs(sess, tenant_a["org_id"]) == []
            assert (
                await finding_repo.list_findings_for_domain(
                    sess,
                    tenant_a["org_id"],
                    tenant_a["domain_id"],
                )
                == []
            )
            assert (await sess.execute(select(Domain.id))).scalars().all() == []
            assert (await sess.execute(select(ScanJob.id))).scalars().all() == []
            assert (await sess.execute(select(Finding.id))).scalars().all() == []

        # 2. WRONG org's app.current_org_id (tenant_b active while querying tenant_a) -> 0 rows!
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_rls_redteam_role"))
            await set_tenant_rls_context(sess, tenant_b["org_id"])

            assert await domain_repo.list_domains(sess, tenant_a["org_id"]) == []
            assert await scan_repo.list_scan_jobs(sess, tenant_a["org_id"]) == []
            assert (
                await finding_repo.list_findings_for_domain(
                    sess,
                    tenant_a["org_id"],
                    tenant_a["domain_id"],
                )
                == []
            )
            # And unscoped SELECT only sees tenant_b's rows, NEVER tenant_a's!
            visible_domain_orgs = (
                await sess.execute(select(Domain.organization_id))
            ).scalars().all()
            assert visible_domain_orgs == [tenant_b["org_id"]]

            # Cross-tenant INSERT into tenant_a while GUC is tenant_b violates WITH CHECK.
            with pytest.raises(DBAPIError):
                await sess.execute(
                    text(
                        "INSERT INTO domains (organization_id, hostname, verification_token) "
                        "VALUES (:org_id, 'forged-rls.example.com', :tok)"
                    ),
                    {"org_id": tenant_a["org_id"], "tok": f"secscan-verify={'b' * 64}"},
                )
            await sess.rollback()

        # 3. MATCHING app.current_org_id (tenant_a) -> returns ONLY tenant_a's rows.
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_rls_redteam_role"))
            await set_tenant_rls_context(sess, tenant_a["org_id"])

            domains_a = await domain_repo.list_domains(sess, tenant_a["org_id"])
            scans_a = await scan_repo.list_scan_jobs(sess, tenant_a["org_id"])
            findings_a = await finding_repo.list_findings_for_domain(
                sess,
                tenant_a["org_id"],
                tenant_a["domain_id"],
            )
            assert [d.id for d in domains_a] == [tenant_a["domain_id"]]
            assert [s.id for s in scans_a] == [tenant_a["scan_id"]]
            assert [f.id for f in findings_a] == [tenant_a["finding_id"]]
    finally:
        if org_ids:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id.in_(org_ids)))
                await cleanup.commit()
