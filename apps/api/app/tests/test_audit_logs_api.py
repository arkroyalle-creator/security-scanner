"""Integration, RBAC, cursor pagination, and RLS tests for Compliance Audit Log API (Build #17)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import AuthContext, get_current_user_id
from app.core.config import Settings, get_settings
from app.core.redis import get_redis
from app.db.repositories import audit_repo
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import AuditLog, Organization, OrganizationMember
from app.services.api_key_service import ApiKeyService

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


def _test_settings() -> Settings:
    base = get_settings()
    return Settings(
        env="development",
        app_name="SecScan-Test",
        log_level="INFO",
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
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_with_all_roles(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str = "audit",
) -> dict[str, uuid.UUID]:
    users = {
        "owner": uuid.uuid4(),
        "admin": uuid.uuid4(),
        "member": uuid.uuid4(),
        "viewer": uuid.uuid4(),
    }
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"

    async with session_factory() as session:
        org = Organization(name=f"Org {slug}", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()

        for role, uid in users.items():
            session.add(
                OrganizationMember(organization_id=org.id, user_id=uid, role=role)
            )
        await session.commit()
        return {"org_id": org.id, **users}


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_audit_logs_returns_newest_first_with_sorted_distinct_actions(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    admin_id = seed["admin"]
    t0 = datetime(2026, 6, 1, 9, 0, 0, tzinfo=UTC)

    try:
        async with session_factory() as session:
            e1 = AuditLog(
                organization_id=org_id,
                actor_user_id=admin_id,
                action="scan.triggered",
                resource_type="scan_job",
                resource_id=uuid.uuid4(),
                event_metadata={"hostname": "app.example.com"},
                ip_address="203.0.113.10",
                created_at=t0,
            )
            e2 = AuditLog(
                organization_id=org_id,
                actor_user_id=admin_id,
                action="domain.verified",
                resource_type="domain",
                resource_id=uuid.uuid4(),
                event_metadata={"method": "dns_txt"},
                ip_address="203.0.113.11",
                created_at=t0 + timedelta(minutes=2),
            )
            e3 = AuditLog(
                organization_id=org_id,
                actor_user_id=None,
                action="api_key.used",
                resource_type="api_key",
                resource_id=uuid.uuid4(),
                event_metadata={"key_prefix": "secscan_k_abcdef"},
                ip_address="203.0.113.12",
                created_at=t0 + timedelta(minutes=5),
            )
            session.add_all([e1, e2, e3])
            await session.commit()
            expected_ids = [str(e3.id), str(e2.id), str(e1.id)]

        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/audit-logs")

        assert resp.status_code == 200
        body = resp.json()
        assert [item["id"] for item in body["items"]] == expected_ids
        assert body["next_cursor"] is None
        assert body["distinct_actions"] == [
            "api_key.used",
            "domain.verified",
            "scan.triggered",
        ]
        assert body["items"][0]["actor_user_id"] is None
        assert body["items"][0]["ip_address"] == "203.0.113.12"
        assert body["items"][0]["metadata"]["key_prefix"] == "secscan_k_abcdef"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_filters_by_action_and_resource_type(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    admin_id = seed["admin"]

    try:
        async with session_factory() as session:
            session.add_all(
                [
                    AuditLog(
                        organization_id=org_id,
                        actor_user_id=admin_id,
                        action="domain.created",
                        resource_type="domain",
                        event_metadata={},
                    ),
                    AuditLog(
                        organization_id=org_id,
                        actor_user_id=admin_id,
                        action="domain.verified",
                        resource_type="domain",
                        event_metadata={},
                    ),
                    AuditLog(
                        organization_id=org_id,
                        actor_user_id=admin_id,
                        action="scan.triggered",
                        resource_type="scan_job",
                        event_metadata={},
                    ),
                ]
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_action = await client.get(
                f"/api/v1/orgs/{org_id}/audit-logs",
                params={"action": "domain.verified"},
            )
            r_res = await client.get(
                f"/api/v1/orgs/{org_id}/audit-logs",
                params={"resource_type": "domain"},
            )

        assert r_action.status_code == 200
        assert [i["action"] for i in r_action.json()["items"]] == ["domain.verified"]

        assert r_res.status_code == 200
        assert len(r_res.json()["items"]) == 2
        assert all(i["resource_type"] == "domain" for i in r_res.json()["items"])
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_cursor_pagination_traverses_all_rows_without_duplicates(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner"]
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    try:
        async with session_factory() as session:
            # Deliberately include tied timestamps to prove keyset (created_at, id) stability.
            for idx in range(5):
                session.add(
                    AuditLog(
                        organization_id=org_id,
                        actor_user_id=owner_id,
                        action=f"event.{idx}",
                        resource_type="domain",
                        event_metadata={"idx": idx},
                        created_at=t0 + timedelta(minutes=idx // 2),
                    )
                )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=owner_id)
        seen_ids: list[str] = []
        cursor: str | None = None
        pages = 0

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            while True:
                params: dict[str, str | int] = {"limit": 2}
                if cursor is not None:
                    params["cursor"] = cursor
                resp = await client.get(f"/api/v1/orgs/{org_id}/audit-logs", params=params)
                assert resp.status_code == 200
                body = resp.json()
                pages += 1
                seen_ids.extend(item["id"] for item in body["items"])
                cursor = body["next_cursor"]
                if cursor is None:
                    break

        assert pages == 3
        assert len(seen_ids) == 5
        assert len(set(seen_ids)) == 5
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_unknown_cursor_returns_empty_list(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    admin_id = seed["admin"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/audit-logs",
                params={"cursor": str(uuid.uuid4())},
            )
        assert resp.status_code == 200
        assert resp.json()["items"] == []
        assert resp.json()["next_cursor"] is None
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("bad_limit", [0, 200])
async def test_audit_logs_invalid_limit_returns_rfc7807_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_limit: int,
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    admin_id = seed["admin"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/audit-logs",
                params={"limit": bad_limit},
            )
        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("allowed_role", ["owner", "admin"])
async def test_audit_logs_allows_owner_and_admin_roles(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    allowed_role: str,
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed[allowed_role])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/audit-logs")
        assert resp.status_code == 200
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("denied_role", ["member", "viewer"])
async def test_audit_logs_forbids_member_and_viewer_roles_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    denied_role: str,
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed[denied_role])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/audit-logs")
        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_unauthenticated_returns_401(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/audit-logs")
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_rejects_api_key_as_human_only(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner"]

    try:
        auth = AuthContext(user_id=owner_id, organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            _key, plaintext = await svc.create_api_key(
                auth,
                name="CI Key",
                scopes=["scans:trigger", "findings:read", "reports:read"],
                ip_address="127.0.0.1",
            )

        app = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/audit-logs",
                headers={"X-API-Key": plaintext},
            )
        assert resp.status_code in (401, 403)
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_audit_logs_cross_tenant_org_returns_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_with_all_roles(session_factory, prefix="aud-a")
        seed_b = await _seed_org_with_all_roles(session_factory, prefix="aud-b")
        org_a = seed_a["org_id"]
        org_b = seed_b["org_id"]
        owner_b = seed_b["owner"]
        org_ids.extend([org_a, org_b])

        app_b = _build_app(db_engine, session_factory, actor_user_id=owner_b)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_a}/audit-logs")
        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_direct_audit_repo_list_fails_closed_without_rls_guc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_with_all_roles(session_factory)
    org_id = seed["org_id"]
    admin_id = seed["admin"]

    try:
        async with session_factory() as session:
            session.add(
                AuditLog(
                    organization_id=org_id,
                    actor_user_id=admin_id,
                    action="domain.verified",
                    resource_type="domain",
                    event_metadata={},
                )
            )
            await session.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_audit_role') "
                    "THEN CREATE ROLE app_rls_audit_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_audit_role"))
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_audit_role"
                )
            )
            await session.commit()

        # Without SET LOCAL app.current_org_id -> MUST return 0 rows (fail-closed!)
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_audit_role"))
            rows_no_ctx, _ = await audit_repo.list_audit_logs(rls_sess, org_id)
            actions_no_ctx = await audit_repo.list_distinct_audit_actions(rls_sess, org_id)
            assert rows_no_ctx == []
            assert actions_no_ctx == []

        # With matching SET LOCAL app.current_org_id -> returns exact tenant audit log
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_audit_role"))
            await set_tenant_rls_context(rls_sess, org_id)
            rows_ok, _ = await audit_repo.list_audit_logs(rls_sess, org_id)
            actions_ok = await audit_repo.list_distinct_audit_actions(rls_sess, org_id)
            assert len(rows_ok) == 1
            assert actions_ok == ["domain.verified"]
    finally:
        await _cleanup_orgs(session_factory, [org_id])
