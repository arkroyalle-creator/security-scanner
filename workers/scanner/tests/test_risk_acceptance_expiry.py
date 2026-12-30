"""Build #23 worker tests: risk-acceptance auto-expiry reopen engine and diff preservation."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import UnifiedFinding
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    finding_events_table,
    findings_table,
)
from scanner_worker.diff_engine import persist_scan_results
from scanner_worker.scheduler import (
    SCHEDULER_LOCK_KEY,
    dispatch_due_scheduled_scans,
    reopen_expired_risk_acceptances,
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
        await client.delete(SCHEDULER_LOCK_KEY)
        yield client
    finally:
        await client.delete(SCHEDULER_LOCK_KEY)
        await client.aclose()


async def _seed_org_domain_scan(
    session: AsyncSession,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, str]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    hostname = f"risk-{org_id.hex[:8]}.example.com"
    now = datetime.now(UTC)

    await session.execute(
        text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
        {"id": org_id, "name": "Risk Expiry Org", "slug": f"risk-{org_id.hex[:10]}"},
    )
    await session.execute(
        text(
            "INSERT INTO domains (id, organization_id, hostname, verification_token, "
            "is_verified, verified_at, verification_expires_at, scan_cadence) "
            "VALUES (:id, :org_id, :host, :tok, TRUE, :now, :exp, 'manual')"
        ),
        {
            "id": domain_id,
            "org_id": org_id,
            "host": hostname,
            "tok": f"secscan-verify={'e' * 64}",
            "now": now,
            "exp": now + timedelta(days=90),
        },
    )
    await session.execute(
        text(
            "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
            "VALUES (:id, :org_id, :dom_id, 'manual', 'running')"
        ),
        {"id": scan_id, "org_id": org_id, "dom_id": domain_id},
    )
    return (org_id, domain_id, scan_id, hostname)


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
        await session.commit()


async def test_reopen_expired_risk_acceptances_transitions_only_expired_rows(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    now = datetime(2026, 8, 1, 12, 0, 0, tzinfo=UTC)
    expired_ts = now - timedelta(hours=2)
    future_ts = now + timedelta(days=30)

    async with session_factory() as session:
        org_id, domain_id, scan_id, hostname = await _seed_org_domain_scan(session)
        expired_id = uuid.uuid4()
        active_id = uuid.uuid4()
        await session.execute(
            findings_table.insert(),
            [
                {
                    "id": expired_id,
                    "organization_id": org_id,
                    "domain_id": domain_id,
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "fingerprint": f"exp-{uuid.uuid4().hex}",
                    "normalized_target": f"https://{hostname}/",
                    "plugin_id": "passive_http_hygiene",
                    "title": "Expired Accepted Risk Finding",
                    "severity": "high",
                    "status": "accepted_risk",
                    "evidence": {},
                    "first_seen_at": now - timedelta(days=40),
                    "last_seen_at": now - timedelta(days=1),
                    "risk_accepted_until": expired_ts,
                    "suppression_reason": "Temporary exception window",
                },
                {
                    "id": active_id,
                    "organization_id": org_id,
                    "domain_id": domain_id,
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "fingerprint": f"act-{uuid.uuid4().hex}",
                    "normalized_target": f"https://{hostname}/login",
                    "plugin_id": "passive_http_hygiene",
                    "title": "Active Accepted Risk Finding",
                    "severity": "medium",
                    "status": "accepted_risk",
                    "evidence": {},
                    "first_seen_at": now - timedelta(days=10),
                    "last_seen_at": now - timedelta(days=1),
                    "risk_accepted_until": future_ts,
                    "suppression_reason": "Approved until Q4",
                },
            ],
        )
        await session.commit()

    try:
        # Invoked directly via scheduler tick (reopen_expired_risk_acceptances runs at start).
        stats = await dispatch_due_scheduled_scans(
            {
                "session_factory": session_factory,
                "redis_client": live_redis,
            },
            now=now,
        )
        assert stats.reopened_expired_risks >= 1

        async with session_factory() as session:
            exp_row = (
                await session.execute(
                    select(
                        findings_table.c.status,
                        findings_table.c.risk_accepted_until,
                    ).where(findings_table.c.id == expired_id)
                )
            ).one()
            assert exp_row.status == "open"
            assert exp_row.risk_accepted_until is None

            act_row = (
                await session.execute(
                    select(
                        findings_table.c.status,
                        findings_table.c.risk_accepted_until,
                    ).where(findings_table.c.id == active_id)
                )
            ).one()
            assert act_row.status == "accepted_risk"
            assert act_row.risk_accepted_until == future_ts

            events = (
                await session.execute(
                    select(
                        finding_events_table.c.event_type,
                        finding_events_table.c.previous_status,
                        finding_events_table.c.new_status,
                        finding_events_table.c.note,
                    ).where(finding_events_table.c.finding_id == expired_id)
                )
            ).all()
            assert len(events) == 1
            assert events[0].event_type == "reopened"
            assert events[0].previous_status == "accepted_risk"
            assert events[0].new_status == "open"
            assert "risk_acceptance_expired" in str(events[0].note)

        # Idempotent second call reopens 0 rows.
        async with session_factory() as session:
            second_count = await reopen_expired_risk_acceptances(
                session,
                now=now,
                organization_id=org_id,
                domain_id=domain_id,
            )
            await session.commit()
        assert second_count == 0
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_diff_engine_preserves_unexpired_accepted_risk_and_reopens_expired_on_rescan(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    now = datetime.now(UTC)

    async with session_factory() as session:
        org_id, domain_id, scan_id, hostname = await _seed_org_domain_scan(session)
        f_unexpired = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id="missing_csp",
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing CSP Header",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-693",
            evidence={"check": "missing_csp"},
            remediation_summary="Add CSP.",
        )
        f_expired = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id="missing_hsts",
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing HSTS Header",
            severity="high",
            cvss_score=Decimal("7.4"),
            cwe_id="CWE-319",
            evidence={"check": "missing_hsts"},
            remediation_summary="Add HSTS.",
        )
        unexpired_id = uuid.uuid4()
        expired_id = uuid.uuid4()

        await session.execute(
            findings_table.insert(),
            [
                {
                    "id": unexpired_id,
                    "organization_id": org_id,
                    "domain_id": domain_id,
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "fingerprint": f_unexpired.fingerprint(),
                    "normalized_target": f_unexpired.normalized_target,
                    "plugin_id": f_unexpired.plugin_id,
                    "title": f_unexpired.title,
                    "severity": f_unexpired.severity,
                    "status": "accepted_risk",
                    "evidence": {},
                    "first_seen_at": now - timedelta(days=5),
                    "last_seen_at": now - timedelta(days=1),
                    "risk_accepted_until": now + timedelta(days=60),
                    "suppression_reason": "Valid 60d risk acceptance",
                },
                {
                    "id": expired_id,
                    "organization_id": org_id,
                    "domain_id": domain_id,
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "fingerprint": f_expired.fingerprint(),
                    "normalized_target": f_expired.normalized_target,
                    "plugin_id": f_expired.plugin_id,
                    "title": f_expired.title,
                    "severity": f_expired.severity,
                    "status": "accepted_risk",
                    "evidence": {},
                    "first_seen_at": now - timedelta(days=35),
                    "last_seen_at": now - timedelta(days=1),
                    "risk_accepted_until": now - timedelta(minutes=5),
                    "suppression_reason": "Expired 30d exception",
                },
            ],
        )
        await session.commit()

    try:
        async with session_factory() as session:
            diff_stats = await persist_scan_results(
                session,
                organization_id=org_id,
                domain_id=domain_id,
                scan_job_id=scan_id,
                assets=[],
                findings=[f_unexpired, f_expired],
                is_complete_scan=True,
            )
            await session.commit()

            unexp_status = await session.scalar(
                select(findings_table.c.status).where(findings_table.c.id == unexpired_id)
            )
            exp_row = (
                await session.execute(
                    select(
                        findings_table.c.status,
                        findings_table.c.risk_accepted_until,
                    ).where(findings_table.c.id == expired_id)
                )
            ).one()

        assert diff_stats["reopened"] == 1
        assert unexp_status == "accepted_risk"
        assert exp_row.status == "open"
        assert exp_row.risk_accepted_until is None
    finally:
        await _cleanup_org(session_factory, org_id)
