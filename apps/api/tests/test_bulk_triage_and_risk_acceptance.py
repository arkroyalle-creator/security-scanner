"""Build #23 API tests: bulk finding triage, risk_accepted_until validation & tenant isolation."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    AuditLog,
    Domain,
    Finding,
    FindingEvent,
    Organization,
    OrganizationMember,
)

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
) -> FastAPI:
    base = get_settings()
    settings = Settings(
        env="development",
        app_name="SecScan-Test",
        log_level="WARNING",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
    )
    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_and_findings(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str = "bulk",
) -> dict[str, uuid.UUID]:
    admin_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(name=f"Org {slug}", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()

        session.add_all(
            [
                OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"),
                OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
            ]
        )
        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.com",
            verification_token=f"secscan-verify={'d' * 64}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
        )
        session.add(domain)
        await session.flush()

        f1 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint=f"fp1-{uuid.uuid4().hex}",
            plugin_id="passive_http_hygiene",
            title="Missing HSTS Header",
            severity="high",
            status="open",
            cvss_score=Decimal("7.4"),
            cwe_id="CWE-319",
            evidence={},
        )
        f2 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint=f"fp2-{uuid.uuid4().hex}",
            plugin_id="passive_http_hygiene",
            title="Missing CSP Header",
            severity="medium",
            status="open",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-693",
            evidence={},
        )
        session.add_all([f1, f2])
        await session.commit()
        return {
            "org_id": org.id,
            "domain_id": domain.id,
            "admin_id": admin_id,
            "viewer_id": viewer_id,
            "f1_id": f1.id,
            "f2_id": f2.id,
        }


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_bulk_triage_updates_atomically_and_writes_events_and_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_findings(session_factory, prefix="bulk-ok")
    expiry = (datetime.now(UTC) + timedelta(days=30)).replace(microsecond=0)
    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/findings/bulk-triage",
                json={
                    # Include duplicate ID to verify deduplication preserving order.
                    "finding_ids": [str(seed["f1_id"]), str(seed["f2_id"]), str(seed["f1_id"])],
                    "status": "accepted_risk",
                    "reason": "Compensating WAF rules active during Q3 migration",
                    "risk_accepted_until": expiry.isoformat(),
                },
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["updated_count"] == 2
        assert body["status"] == "accepted_risk"
        assert body["suppression_reason"] == "Compensating WAF rules active during Q3 migration"
        assert body["risk_accepted_until"] is not None
        assert body["finding_ids"] == [str(seed["f1_id"]), str(seed["f2_id"])]

        async with session_factory() as session:
            events = (
                await session.execute(
                    select(FindingEvent).where(
                        FindingEvent.organization_id == seed["org_id"],
                        FindingEvent.event_type == "status_changed",
                    )
                )
            ).scalars().all()
            assert len(events) == 2
            assert {ev.finding_id for ev in events} == {seed["f1_id"], seed["f2_id"]}

            audits = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == seed["org_id"],
                        AuditLog.action == "finding.bulk_triaged",
                    )
                )
            ).scalars().all()
            assert len(audits) == 1
            meta = audits[0].event_metadata
            assert meta["count"] == 2
            assert meta["status"] == "accepted_risk"
            assert meta["reason"] == "Compensating WAF rules active during Q3 migration"
            assert meta["finding_ids"] == [str(seed["f1_id"]), str(seed["f2_id"])]
    finally:
        await _cleanup_orgs(session_factory, [seed["org_id"]])


async def test_validation_rejects_missing_short_reason_and_invalid_risk_expiry_with_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_findings(session_factory, prefix="bulk-val")
    now = datetime.now(UTC)
    past_dt = (now - timedelta(hours=1)).isoformat()
    too_far_dt = (now + timedelta(days=366)).isoformat()
    valid_30d = (now + timedelta(days=30)).replace(microsecond=0)
    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # 1. Missing or < 3 char reason on accepted_risk & false_positive -> 422
            for bad_payload in (
                {"status": "accepted_risk"},
                {"status": "accepted_risk", "reason": "ok"},
                {"status": "false_positive", "reason": "  "},
            ):
                r_single = await client.patch(
                    f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                    json=bad_payload,
                )
                assert r_single.status_code == 422

                r_bulk = await client.post(
                    f"/api/v1/orgs/{seed['org_id']}/findings/bulk-triage",
                    json={"finding_ids": [str(seed["f1_id"])], **bad_payload},
                )
                assert r_bulk.status_code == 422

            # 2. Past date, >365d date, or expiry on non-accepted_risk status -> 422
            for bad_expiry_payload in (
                {
                    "status": "accepted_risk",
                    "reason": "Valid rationale",
                    "risk_accepted_until": past_dt,
                },
                {
                    "status": "accepted_risk",
                    "reason": "Valid rationale",
                    "risk_accepted_until": too_far_dt,
                },
                {
                    "status": "acknowledged",
                    "reason": "Valid rationale",
                    "risk_accepted_until": valid_30d.isoformat(),
                },
            ):
                r_exp = await client.patch(
                    f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                    json=bad_expiry_payload,
                )
                assert r_exp.status_code == 422

            # 3. Valid +30d expiry persists and surfaces in GET list & GET detail
            r_ok = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={
                    "status": "accepted_risk",
                    "reason": "Temporary CDN header rollout window",
                    "risk_accepted_until": valid_30d.isoformat(),
                },
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["finding"]["suppression_reason"] == (
                "Temporary CDN header rollout window"
            )
            assert r_ok.json()["finding"]["risk_accepted_until"] is not None

            r_list = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/domains/{seed['domain_id']}/findings"
            )
            assert r_list.status_code == 200
            f1_listed = next(
                item for item in r_list.json()["items"] if item["id"] == str(seed["f1_id"])
            )
            assert f1_listed["risk_accepted_until"] is not None
            assert f1_listed["suppression_reason"] == "Temporary CDN header rollout window"

            r_detail = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}"
            )
            assert r_detail.status_code == 200
            assert r_detail.json()["risk_accepted_until"] is not None
            assert r_detail.json()["suppression_reason"] == "Temporary CDN header rollout window"

            # 4. Transitioning away from accepted_risk automatically clears risk_accepted_until
            r_reopen = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": "open", "note": "Reopening for sprint fix"},
            )
            assert r_reopen.status_code == 200
            assert r_reopen.json()["finding"]["status"] == "open"
            assert r_reopen.json()["finding"]["risk_accepted_until"] is None
            assert r_reopen.json()["finding"]["suppression_reason"] is None
    finally:
        await _cleanup_orgs(session_factory, [seed["org_id"]])


async def test_bulk_triage_all_or_nothing_tenant_isolation_and_viewer_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed_a = await _seed_org_and_findings(session_factory, prefix="iso-a")
    seed_b = await _seed_org_and_findings(session_factory, prefix="iso-b")
    try:
        app_admin = _build_app(db_engine, session_factory, actor_user_id=seed_a["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_admin),
            base_url="http://test",
        ) as client_admin:
            # Mix valid Org A finding + cross-org Org B finding -> 404, ZERO partial updates!
            r_cross = await client_admin.post(
                f"/api/v1/orgs/{seed_a['org_id']}/findings/bulk-triage",
                json={
                    "finding_ids": [str(seed_a["f1_id"]), str(seed_b["f1_id"])],
                    "status": "acknowledged",
                },
            )
            assert r_cross.status_code == 404

            # Mix valid Org A finding + nonexistent UUID -> 404, ZERO partial updates!
            r_missing = await client_admin.post(
                f"/api/v1/orgs/{seed_a['org_id']}/findings/bulk-triage",
                json={
                    "finding_ids": [str(seed_a["f1_id"]), str(uuid.uuid4())],
                    "status": "acknowledged",
                },
            )
            assert r_missing.status_code == 404

        # Verify Org A's f1 remained untouched ("open") after both aborted batches.
        async with session_factory() as session:
            f1_row = await session.get(Finding, seed_a["f1_id"])
            assert f1_row is not None
            assert f1_row.status == "open"

        # Viewer receives 403 Forbidden on bulk-triage.
        app_viewer = _build_app(db_engine, session_factory, actor_user_id=seed_a["viewer_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_viewer),
            base_url="http://test",
        ) as client_viewer:
            r_viewer = await client_viewer.post(
                f"/api/v1/orgs/{seed_a['org_id']}/findings/bulk-triage",
                json={
                    "finding_ids": [str(seed_a["f1_id"])],
                    "status": "acknowledged",
                },
            )
            assert r_viewer.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, [seed_a["org_id"], seed_b["org_id"]])
