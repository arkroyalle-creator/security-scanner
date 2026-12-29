"""Integration tests for Findings browsing, timeline detail, RBAC, and human triage API v1."""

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
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_findings_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
) -> FastAPI:
    live_settings = get_settings()
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_domain_and_findings(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    member_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Findings Org {uuid.uuid4().hex[:6]}",
            slug=f"find-org-{uuid.uuid4().hex[:10]}",
        )
        session.add(org)
        await session.flush()

        session.add_all([
            OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
            OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"),
            OrganizationMember(organization_id=org.id, user_id=member_id, role="member"),
            OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
        ])

        domain = Domain(
            organization_id=org.id,
            hostname=f"f-{uuid.uuid4().hex[:8]}.example.com",
            verification_token=f"secscan-verify={'a' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()

        sample_triage = {
            "executive_summary": (
                "The HTTPS service omits HSTS headers, exposing users to downgrade attacks."
            ),
            "business_risk": (
                "Active attackers could intercept session tokens on initial unencrypted requests."
            ),
            "false_positive_prob": 0.05,
            "false_positive_reason": "Observed directly on HTTPS response headers.",
            "remediation_steps": ["Enable Strict-Transport-Security with max-age=31536000."],
            "code_fix_snippet": 'add_header Strict-Transport-Security "max-age=31536000" always;',
            "triage_source": "deterministic_fallback",
            "model_name": "deterministic-template-v1",
        }

        f1 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint="1" * 64,
            plugin_id="passive_http_hygiene",
            title="Wildcard CORS With Credentials",
            severity="high",
            status="open",
            cvss_score=Decimal("7.5"),
            cwe_id="CWE-942",
            evidence={"url": f"https://{domain.hostname}/"},
            ai_triage=sample_triage,
            last_seen_at=now - timedelta(minutes=1),
        )
        f2 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint="2" * 64,
            plugin_id="passive_http_hygiene",
            title="Missing HSTS Header",
            severity="medium",
            status="open",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-319",
            evidence={"url": f"https://{domain.hostname}/"},
            ai_triage=sample_triage,
            last_seen_at=now - timedelta(minutes=10),
        )
        f3 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint="3" * 64,
            plugin_id="dns_hygiene",
            title="Missing CAA Record",
            severity="low",
            status="fixed",
            cvss_score=Decimal("3.1"),
            cwe_id="CWE-295",
            evidence={"hostname": domain.hostname},
            last_seen_at=now - timedelta(minutes=20),
            resolved_at=now - timedelta(minutes=5),
        )
        session.add_all([f1, f2, f3])
        await session.flush()

        session.add(
            FindingEvent(
                organization_id=org.id,
                finding_id=f1.id,
                event_type="detected",
                new_status="open",
                note="Detected on initial scan",
                created_at=now - timedelta(minutes=30),
            )
        )
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "member_id": member_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
            "f1_id": f1.id,
            "f2_id": f2.id,
            "f3_id": f3.id,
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


async def test_list_domain_findings_supports_pagination_and_filters(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed["viewer_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            p1 = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/domains/{seed['domain_id']}/findings",
                params={"limit": 2},
            )
            assert p1.status_code == 200
            p1_body = p1.json()
            assert len(p1_body["items"]) == 2
            assert p1_body["items"][0]["id"] == str(seed["f1_id"])
            assert p1_body["items"][1]["id"] == str(seed["f2_id"])
            assert p1_body["next_cursor"] is not None

            p2 = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/domains/{seed['domain_id']}/findings",
                params={"limit": 2, "cursor": p1_body["next_cursor"]},
            )
            assert p2.status_code == 200
            p2_body = p2.json()
            assert len(p2_body["items"]) == 1
            assert p2_body["items"][0]["id"] == str(seed["f3_id"])
            assert p2_body["next_cursor"] is None

            # Severity + status filter
            filtered = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/domains/{seed['domain_id']}/findings",
                params={"severity": "high", "status": "open"},
            )
            assert filtered.status_code == 200
            assert [item["id"] for item in filtered.json()["items"]] == [str(seed["f1_id"])]
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_list_domain_findings_returns_404_for_unknown_or_cross_tenant_domain(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_findings(session_factory)
        seed_b = await _seed_org_domain_and_findings(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_a = _build_findings_app(db_engine, session_factory, actor_user_id=seed_a["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            missing = await client_a.get(
                f"/api/v1/orgs/{seed_a['org_id']}/domains/{uuid.uuid4()}/findings",
            )
            assert missing.status_code == 404

            cross_idor = await client_a.get(
                f"/api/v1/orgs/{seed_a['org_id']}/domains/{seed_b['domain_id']}/findings",
            )
            assert cross_idor.status_code == 404

            cross_direct = await client_a.get(
                f"/api/v1/orgs/{seed_b['org_id']}/domains/{seed_b['domain_id']}/findings",
            )
            assert cross_direct.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_get_finding_detail_returns_ai_triage_and_timeline_and_blocks_cross_tenant(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_findings(session_factory)
        seed_b = await _seed_org_domain_and_findings(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_a = _build_findings_app(db_engine, session_factory, actor_user_id=seed_a["viewer_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            detail = await client_a.get(
                f"/api/v1/orgs/{seed_a['org_id']}/findings/{seed_a['f1_id']}",
            )
            assert detail.status_code == 200
            body = detail.json()
            assert body["id"] == str(seed_a["f1_id"])
            assert body["ai_triage"]["triage_source"] == "deterministic_fallback"
            assert len(body["events"]) == 1
            assert body["events"][0]["event_type"] == "detected"

            assert (
                await client_a.get(
                    f"/api/v1/orgs/{seed_a['org_id']}/findings/{uuid.uuid4()}",
                )
            ).status_code == 404
            assert (
                await client_a.get(
                    f"/api/v1/orgs/{seed_a['org_id']}/findings/{seed_b['f1_id']}",
                )
            ).status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize(
    "target_status",
    ["acknowledged", "false_positive", "accepted_risk", "open"],
)
async def test_patch_finding_admin_transitions_and_records_event_and_audit(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    target_status: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed["admin_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": target_status, "note": f"Triaged as {target_status}"},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["finding"]["status"] == target_status
        assert body["event"]["event_type"] == "status_changed"
        assert body["event"]["previous_status"] == "open"
        assert body["event"]["new_status"] == target_status
        assert body["event"]["actor_user_id"] == str(seed["admin_id"])
        assert body["event"]["note"] == f"Triaged as {target_status}"

        async with session_factory() as session:
            finding_row = await session.get(Finding, seed["f1_id"])
            assert finding_row is not None
            assert finding_row.status == target_status

            audit_rows = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == seed["org_id"],
                        AuditLog.action == "finding.status_changed",
                        AuditLog.resource_id == seed["f1_id"],
                    )
                )
            ).scalars().all()
            assert len(audit_rows) == 1
            assert audit_rows[0].event_metadata["new_status"] == target_status
            assert audit_rows[0].event_metadata["previous_status"] == "open"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_patch_finding_owner_succeeds_and_redacts_secrets_in_note(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed["owner_id"])
        syn_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f3_id']}",
                json={"status": "open", "note": f"Reopening after key leak {syn_aws}"},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["finding"]["status"] == "open"
        assert body["finding"]["resolved_at"] is None
        assert syn_aws not in str(body["event"]["note"])
        assert "[REDACTED_AWS_KEY]" in str(body["event"]["note"])
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize("role_key", ["viewer_id", "member_id"])
async def test_patch_finding_rejects_viewer_and_member_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    role_key: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed[role_key])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": "acknowledged"},
            )
        assert resp.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_patch_finding_blocks_cross_tenant_and_missing_finding(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_findings(session_factory)
        seed_b = await _seed_org_domain_and_findings(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_a = _build_findings_app(db_engine, session_factory, actor_user_id=seed_a["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            assert (
                await client_a.patch(
                    f"/api/v1/orgs/{seed_a['org_id']}/findings/{seed_b['f1_id']}",
                    json={"status": "false_positive"},
                )
            ).status_code == 404
            assert (
                await client_a.patch(
                    f"/api/v1/orgs/{seed_b['org_id']}/findings/{seed_b['f1_id']}",
                    json={"status": "false_positive"},
                )
            ).status_code == 403
            assert (
                await client_a.patch(
                    f"/api/v1/orgs/{seed_a['org_id']}/findings/{uuid.uuid4()}",
                    json={"status": "acknowledged"},
                )
            ).status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize("invalid_status", ["deleted", "fixed", "resolved", ""])
async def test_patch_finding_rejects_invalid_status_with_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    invalid_status: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed["admin_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": invalid_status},
            )
        assert resp.status_code == 422
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_finding_detail_timeline_reflects_multiple_triage_transitions(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org_domain_and_findings(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_findings_app(db_engine, session_factory, actor_user_id=seed["admin_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r1 = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": "acknowledged", "note": "Investigating"},
            )
            assert r1.status_code == 200
            r2 = await client.patch(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
                json={"status": "accepted_risk", "note": "Accepted per Q1 risk register"},
            )
            assert r2.status_code == 200

            detail = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/findings/{seed['f1_id']}",
            )
            assert detail.status_code == 200
            events = detail.json()["events"]
            assert len(events) == 3
            assert [ev["new_status"] for ev in events] == ["accepted_risk", "acknowledged", "open"]
    finally:
        await _cleanup_orgs(session_factory, org_ids)
