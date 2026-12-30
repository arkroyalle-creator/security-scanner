"""Build #25 Pillar 1 Red-Team: Full-Surface Multi-Tenant IDOR, 10-Table RLS, RBAC & Auth."""

import base64
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import AuthContext, get_current_user_id
from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    ApiKey,
    Asset,
    AuditLog,
    Domain,
    Finding,
    FindingEvent,
    NotificationChannel,
    Organization,
    OrganizationMember,
    ScanJob,
    ScanReport,
    WebhookDelivery,
)
from app.services.api_key_service import ApiKeyService

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="

_ALL_10_RLS_MODELS = (
    Domain,
    Asset,
    ScanJob,
    Finding,
    FindingEvent,
    ScanReport,
    NotificationChannel,
    WebhookDelivery,
    ApiKey,
    AuditLog,
)


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _NoopQueue:
    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, domain_id, queue_name)
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, queue_name)
        return f"purge:{purge_job_id}"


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


def _test_settings() -> Settings:
    base = get_settings()
    return Settings(
        env="development",
        app_name="SecScan-RedTeam",
        log_level="WARNING",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID | None = None,
) -> FastAPI:
    app = create_app(settings=_test_settings())

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_scan_queue] = lambda: _NoopQueue()
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_full_tenant(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str,
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Tenant {slug}",
            slug=slug,
            plan_tier="agency",
            max_domains=30,
            max_scans_per_month=300,
        )
        session.add(org)
        await session.flush()

        m_owner = OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner")
        m_admin = OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin")
        m_viewer = OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer")
        session.add_all([m_owner, m_admin, m_viewer])

        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.com",
            verification_token=f"secscan-verify={'a' * 64}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
            last_security_score=78,
        )
        session.add(domain)
        await session.flush()

        asset = Asset(
            organization_id=org.id,
            domain_id=domain.id,
            asset_type="http_service",
            value=f"https://{domain.hostname}",
            is_active=True,
        )
        session.add(asset)
        await session.flush()

        scan = ScanJob(
            organization_id=org.id,
            domain_id=domain.id,
            trigger_type="manual",
            status="completed",
            score=78,
            findings_summary={"high": 1, "total": 1},
            completed_at=now,
        )
        session.add(scan)
        await session.flush()

        finding = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            asset_id=asset.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{domain.hostname}/",
            plugin_id="passive_http_hygiene",
            title=f"Secret Finding {slug}",
            severity="high",
            status="open",
            evidence={"tenant": slug},
        )
        session.add(finding)
        await session.flush()

        event = FindingEvent(
            organization_id=org.id,
            finding_id=finding.id,
            scan_job_id=scan.id,
            event_type="detected",
            new_status="open",
        )
        report = ScanReport(
            organization_id=org.id,
            scan_job_id=scan.id,
            format="pdf",
            storage_key=f"{org.id}/{scan.id}.pdf",
            sha256_hash="0" * 64,
            file_size_bytes=128,
        )
        channel = NotificationChannel(
            organization_id=org.id,
            name="Ops Webhook",
            channel_type="webhook",
            encrypted_config=b"cipher-placeholder",
            min_severity="high",
            is_enabled=True,
        )
        session.add_all([event, report, channel])
        await session.flush()

        delivery = WebhookDelivery(
            organization_id=org.id,
            channel_id=channel.id,
            scan_job_id=scan.id,
            attempt_number=1,
            http_status=200,
            status="delivered",
        )
        api_key = ApiKey(
            organization_id=org.id,
            name="Seeded Key",
            key_prefix="secscan_k_seed",
            key_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            scopes=["scans:read"],
        )
        audit = AuditLog(
            organization_id=org.id,
            actor_user_id=owner_id,
            action="seed.created",
            resource_type="organization",
            resource_id=org.id,
            event_metadata={"seed": True},
        )
        session.add_all([delivery, api_key, audit])
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "viewer_id": viewer_id,
            "owner_member_id": m_owner.id,
            "admin_member_id": m_admin.id,
            "domain_id": domain.id,
            "asset_id": asset.id,
            "scan_id": scan.id,
            "finding_id": finding.id,
            "channel_id": channel.id,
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


# ---------------------------------------------------------------------------
# 1. Cross-Tenant IDOR Attack Matrix (Org A Owner -> Org B Resources)
# ---------------------------------------------------------------------------


async def test_redteam_cross_tenant_idor_matrix_fails_closed(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_a = await _seed_full_tenant(session_factory, prefix="idor-a")
    org_b = await _seed_full_tenant(session_factory, prefix="idor-b")
    try:
        app = _build_app(db_engine, session_factory, actor_user_id=org_a["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # Direct Org B path attempts as Org A owner -> 403 Forbidden
            direct_org_b_requests = [
                ("GET", f"/api/v1/orgs/{org_b['org_id']}/overview", None),
                (
                    "GET",
                    f"/api/v1/orgs/{org_b['org_id']}/domains/{org_b['domain_id']}/assets",
                    None,
                ),
                (
                    "GET",
                    f"/api/v1/orgs/{org_b['org_id']}/domains/{org_b['domain_id']}/trends",
                    None,
                ),
                ("GET", f"/api/v1/orgs/{org_b['org_id']}/usage", None),
                ("GET", f"/api/v1/orgs/{org_b['org_id']}/settings", None),
                ("PATCH", f"/api/v1/orgs/{org_b['org_id']}/settings", {"report_language": "en"}),
                ("GET", f"/api/v1/orgs/{org_b['org_id']}/audit-logs", None),
                ("GET", f"/api/v1/orgs/{org_b['org_id']}/members", None),
                (
                    "POST",
                    f"/api/v1/orgs/{org_b['org_id']}/members",
                    {"user_id": str(uuid.uuid4()), "role": "viewer"},
                ),
                (
                    "GET",
                    f"/api/v1/orgs/{org_b['org_id']}/domains/{org_b['domain_id']}/findings/export?format=csv",
                    None,
                ),
                (
                    "GET",
                    f"/api/v1/orgs/{org_b['org_id']}/domains/{org_b['domain_id']}/findings/export?format=json",
                    None,
                ),
            ]
            for method, path, body in direct_org_b_requests:
                resp = await client.request(method, path, json=body)
                assert resp.status_code == 403, (
                    f"Expected 403 for {method} {path}, got {resp.status_code}"
                )

            # Cross-org IDOR via Org A URL with Org B child resource IDs -> 404 Not Found
            idor_requests = [
                ("GET", f"/api/v1/orgs/{org_a['org_id']}/scans/{org_b['scan_id']}/diff", None),
                (
                    "GET",
                    f"/api/v1/orgs/{org_a['org_id']}/scans/{org_b['scan_id']}/report.sarif",
                    None,
                ),
                (
                    "PATCH",
                    f"/api/v1/orgs/{org_a['org_id']}/domains/{org_b['domain_id']}",
                    {"scan_cadence": "daily"},
                ),
                (
                    "GET",
                    f"/api/v1/orgs/{org_a['org_id']}/notification-channels/{org_b['channel_id']}/deliveries",
                    None,
                ),
                (
                    "POST",
                    f"/api/v1/orgs/{org_a['org_id']}/findings/bulk-triage",
                    {
                        "finding_ids": [str(org_a["finding_id"]), str(org_b["finding_id"])],
                        "status": "acknowledged",
                    },
                ),
            ]
            for method, path, body in idor_requests:
                resp = await client.request(method, path, json=body)
                assert resp.status_code == 404, (
                    f"Expected 404 for {method} {path}, got {resp.status_code}"
                )

        # Confirm mixed bulk-triage mutated ZERO rows in either org.
        async with session_factory() as session:
            fa = await session.get(Finding, org_a["finding_id"])
            fb = await session.get(Finding, org_b["finding_id"])
            assert fa is not None and fa.status == "open"
            assert fb is not None and fb.status == "open"
    finally:
        await _cleanup_orgs(session_factory, [org_a["org_id"], org_b["org_id"]])


# ---------------------------------------------------------------------------
# 2. All 10 Tenant Tables GUC RLS Fail-Closed SQL Audit
# ---------------------------------------------------------------------------


async def test_redteam_all_10_tenant_tables_enforce_guc_rls_fail_closed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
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

    org_a = await _seed_full_tenant(session_factory, prefix="rls10-a")
    org_b = await _seed_full_tenant(session_factory, prefix="rls10-b")
    try:
        # Without SET LOCAL app.current_org_id -> 0 rows on ALL 10 tenant tables
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_rls_redteam_role"))
            for model in _ALL_10_RLS_MODELS:
                cnt = int((await sess.execute(select(func.count(model.id)))).scalar_one())
                assert cnt == 0, f"RLS leak without GUC on {model.__tablename__}: saw {cnt} rows"

        # With Org B GUC active -> 0 rows belonging to Org A across ALL 10 tables
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_rls_redteam_role"))
            await set_tenant_rls_context(sess, org_b["org_id"])
            for model in _ALL_10_RLS_MODELS:
                leaked = int(
                    (
                        await sess.execute(
                            select(func.count(model.id)).where(
                                model.organization_id == org_a["org_id"]
                            )
                        )
                    ).scalar_one()
                )
                assert leaked == 0, (
                    f"Cross-tenant RLS leak on {model.__tablename__}: saw {leaked} rows"
                )
    finally:
        await _cleanup_orgs(session_factory, [org_a["org_id"], org_b["org_id"]])


# ---------------------------------------------------------------------------
# 3. Human-Only Admin Routes Reject Maximum-Scope X-API-Key
# ---------------------------------------------------------------------------


async def test_redteam_human_only_admin_routes_reject_max_scope_api_key(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org = await _seed_full_tenant(session_factory, prefix="apikey-boundary")
    settings = _test_settings()
    try:
        async with session_factory() as session:
            key_svc = ApiKeyService(session=session, settings=settings)
            owner_auth = AuthContext(
                user_id=org["owner_id"],
                organization_id=org["org_id"],
                role="owner",
                auth_method="jwt",
            )
            key_record, max_key = await key_svc.create_api_key(
                owner_auth,
                name="Max Scope Machine Key",
                scopes=[
                    "scans:trigger",
                    "scans:read",
                    "findings:read",
                    "findings:write",
                    "domains:read",
                    "reports:read",
                ],
                ip_address="127.0.0.1",
            )
            key_id = key_record.id

        app = _build_app(db_engine, session_factory, actor_user_id=None)
        headers = {"X-API-Key": max_key}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            human_only_calls = [
                ("GET", f"/api/v1/orgs/{org['org_id']}/members", None),
                (
                    "POST",
                    f"/api/v1/orgs/{org['org_id']}/members",
                    {"user_id": str(uuid.uuid4()), "role": "viewer"},
                ),
                ("GET", f"/api/v1/orgs/{org['org_id']}/audit-logs", None),
                ("GET", f"/api/v1/orgs/{org['org_id']}/api-keys", None),
                (
                    "POST",
                    f"/api/v1/orgs/{org['org_id']}/api-keys",
                    {"name": "Escalated Key", "scopes": ["scans:read"]},
                ),
                ("PATCH", f"/api/v1/orgs/{org['org_id']}/settings", {"report_language": "en"}),
                (
                    "POST",
                    f"/api/v1/orgs/{org['org_id']}/notification-channels",
                    {
                        "name": "Sneaky Hook",
                        "channel_type": "webhook",
                        "config": {"url": "https://hooks.example.com/test"},
                        "min_severity": "high",
                    },
                ),
                ("DELETE", f"/api/v1/orgs/{org['org_id']}", None),
            ]
            for method, path, body in human_only_calls:
                resp = await client.request(method, path, headers=headers, json=body)
                assert resp.status_code in {401, 403}, (
                    f"Human-only route {method} {path} accepted X-API-Key ({resp.status_code})!"
                )

            # Revoke key and verify subsequent machine-permitted route returns 401
            async with session_factory() as session:
                key_svc2 = ApiKeyService(session=session, settings=settings)
                await key_svc2.revoke_api_key(
                    AuthContext(
                        user_id=org["owner_id"],
                        organization_id=org["org_id"],
                        role="owner",
                        auth_method="jwt",
                    ),
                    key_id=key_id,
                    ip_address="127.0.0.1",
                )

            revoked_resp = await client.get(
                f"/api/v1/orgs/{org['org_id']}/overview",
                headers=headers,
            )
            assert revoked_resp.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, [org["org_id"]])


# ---------------------------------------------------------------------------
# 4. RBAC Privilege Escalation & Forged alg:none JWT Tampering
# ---------------------------------------------------------------------------


async def test_redteam_rbac_escalation_and_forged_alg_none_jwt_blocked(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org = await _seed_full_tenant(session_factory, prefix="rbac-esc")
    try:
        # 1. Viewer cannot perform ANY write mutation
        app_viewer = _build_app(db_engine, session_factory, actor_user_id=org["viewer_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_viewer),
            base_url="http://test",
        ) as client:
            viewer_writes = [
                (
                    "POST",
                    f"/api/v1/orgs/{org['org_id']}/findings/bulk-triage",
                    {"finding_ids": [str(org["finding_id"])], "status": "acknowledged"},
                ),
                (
                    "PATCH",
                    f"/api/v1/orgs/{org['org_id']}/findings/{org['finding_id']}",
                    {"status": "acknowledged"},
                ),
                (
                    "PATCH",
                    f"/api/v1/orgs/{org['org_id']}/domains/{org['domain_id']}",
                    {"scan_cadence": "daily"},
                ),
                (
                    "POST",
                    f"/api/v1/orgs/{org['org_id']}/members",
                    {"user_id": str(uuid.uuid4()), "role": "viewer"},
                ),
                ("PATCH", f"/api/v1/orgs/{org['org_id']}/settings", {"report_language": "en"}),
            ]
            for method, path, body in viewer_writes:
                r = await client.request(method, path, json=body)
                assert r.status_code == 403, f"Viewer allowed on {method} {path}: {r.status_code}"

        # 2. Admin cannot escalate self/others to owner or demote/remove owner
        app_admin = _build_app(db_engine, session_factory, actor_user_id=org["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_admin),
            base_url="http://test",
        ) as client:
            r_add_owner = await client.post(
                f"/api/v1/orgs/{org['org_id']}/members",
                json={"user_id": str(uuid.uuid4()), "role": "owner"},
            )
            assert r_add_owner.status_code == 403

            r_promote_self = await client.patch(
                f"/api/v1/orgs/{org['org_id']}/members/{org['admin_member_id']}",
                json={"role": "owner"},
            )
            assert r_promote_self.status_code == 403

            r_demote_owner = await client.patch(
                f"/api/v1/orgs/{org['org_id']}/members/{org['owner_member_id']}",
                json={"role": "admin"},
            )
            assert r_demote_owner.status_code == 403

            r_del_owner = await client.delete(
                f"/api/v1/orgs/{org['org_id']}/members/{org['owner_member_id']}",
            )
            assert r_del_owner.status_code == 403

        # 3. Last owner cannot be removed or demoted even by owner (409 Conflict)
        app_owner = _build_app(db_engine, session_factory, actor_user_id=org["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_owner),
            base_url="http://test",
        ) as client:
            r_last_demote = await client.patch(
                f"/api/v1/orgs/{org['org_id']}/members/{org['owner_member_id']}",
                json={"role": "admin"},
            )
            assert r_last_demote.status_code == 409

            r_last_del = await client.delete(
                f"/api/v1/orgs/{org['org_id']}/members/{org['owner_member_id']}",
            )
            assert r_last_del.status_code == 409

        # 4. Unsigned alg:none JWT and malformed Bearer tokens MUST return 401
        app_unauth = _build_app(db_engine, session_factory, actor_user_id=None)
        hdr = base64.urlsafe_b64encode(
            json.dumps({"alg": "none", "typ": "JWT"}).encode()
        ).decode().rstrip("=")
        pld = base64.urlsafe_b64encode(
            json.dumps({"sub": str(org["owner_id"]), "aud": "authenticated"}).encode()
        ).decode().rstrip("=")
        alg_none_token = f"{hdr}.{pld}."

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_unauth),
            base_url="http://test",
        ) as client:
            for bad_token in (alg_none_token, "not-a-jwt", "a.b.c"):
                r_jwt = await client.get(
                    f"/api/v1/orgs/{org['org_id']}/overview",
                    headers={"Authorization": f"Bearer {bad_token}"},
                )
                assert r_jwt.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, [org["org_id"]])
