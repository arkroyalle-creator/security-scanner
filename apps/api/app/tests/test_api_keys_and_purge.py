"""Integration and RLS tests for Scoped API Keys, Owner-Only Org Purge, and dev seed guard."""

import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    ApiKey,
    AuditLog,
    Organization,
    OrganizationMember,
    OrgPurgeJob,
)
from app.services.api_key_service import hash_api_key

_TEST_SALT = "test-suite-unique-salt-value-0123456789"
_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _RecordingQueue:
    def __init__(self, *, fail_with: Exception | None = None) -> None:
        self.purge_jobs: list[dict[str, str]] = []
        self._fail_with = fail_with

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        if self._fail_with is not None:
            raise self._fail_with
        self.purge_jobs.append({
            "purge_job_id": str(purge_job_id),
            "organization_id": str(organization_id),
            "queue_name": queue_name,
        })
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
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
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
    queue: _RecordingQueue | None = None,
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
        ip_hash_salt=_TEST_SALT,
        channel_encryption_key=_TEST_AES_KEY,
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    app.dependency_overrides[get_scan_queue] = lambda: (
        queue if queue is not None else _RecordingQueue()
    )
    return app


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    member_id = uuid.uuid4()
    viewer_id = uuid.uuid4()

    async with session_factory() as session:
        org = Organization(
            name=f"Keys Org {uuid.uuid4().hex[:6]}",
            slug=f"keys-org-{uuid.uuid4().hex[:10]}",
        )
        session.add(org)
        await session.flush()

        session.add_all([
            OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
            OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"),
            OrganizationMember(organization_id=org.id, user_id=member_id, role="member"),
            OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
        ])
        await session.commit()
        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "member_id": member_id,
            "viewer_id": viewer_id,
        }


async def _cleanup(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
    purge_job_ids: list[uuid.UUID] | None = None,
) -> None:
    async with session_factory() as session:
        if purge_job_ids:
            await session.execute(delete(OrgPurgeJob).where(OrgPurgeJob.id.in_(purge_job_ids)))
        if org_ids:
            await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


# ---------------------------------------------------------------------------
# 1. Scoped API Keys CRUD, Hashing, RBAC, Isolation & GUC RLS
# ---------------------------------------------------------------------------


async def test_api_keys_create_list_revoke_hashes_only_and_writes_audits(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/api-keys",
                json={"name": "GitHub Actions CI", "scopes": ["scans:trigger", "findings:read"]},
            )
            assert created.status_code == 201
            body = created.json()
            plaintext = body["plaintext_key"]
            key_id = uuid.UUID(body["id"])
            assert plaintext.startswith("secscan_k_")
            assert len(plaintext) == len("secscan_k_") + 64
            assert body["key_prefix"] == plaintext[:16]
            assert body["scopes"] == ["scans:trigger", "findings:read"]
            assert body["revoked_at"] is None
            assert "key_hash" not in body

            # DB stores ONLY salted SHA-256 hash — never plaintext.
            async with session_factory() as session:
                db_key = await session.get(ApiKey, key_id)
                assert db_key is not None
                assert db_key.key_hash == hash_api_key(plaintext, salt=_TEST_SALT)
                assert db_key.key_hash != plaintext

            # GET never exposes key_hash or plaintext.
            listed = await client.get(f"/api/v1/orgs/{seed['org_id']}/api-keys")
            assert listed.status_code == 200
            items = listed.json()["items"]
            assert len(items) == 1
            assert items[0]["id"] == str(key_id)
            assert "key_hash" not in items[0]
            assert "plaintext_key" not in items[0]
            assert plaintext not in listed.text

            # DELETE revokes the key (sets revoked_at).
            revoked = await client.delete(f"/api/v1/orgs/{seed['org_id']}/api-keys/{key_id}")
            assert revoked.status_code == 204

            async with session_factory() as session:
                db_key_after = await session.get(ApiKey, key_id)
                assert db_key_after is not None
                assert db_key_after.revoked_at is not None

                audits = (
                    await session.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.organization_id == seed["org_id"],
                            AuditLog.resource_id == key_id,
                        )
                        .order_by(AuditLog.created_at.asc())
                    )
                ).scalars().all()
                assert [a.action for a in audits] == ["api_key.created", "api_key.revoked"]
                assert plaintext not in str(audits[0].event_metadata)
    finally:
        await _cleanup(session_factory, org_ids)


@pytest.mark.parametrize("role_key", ["viewer_id", "member_id"])
async def test_api_keys_rejects_viewer_and_member_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    role_key: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_app(db_engine, session_factory, actor_user_id=seed[role_key])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            assert (
                await client.post(
                    f"/api/v1/orgs/{seed['org_id']}/api-keys",
                    json={"name": "Denied Key"},
                )
            ).status_code == 403
            assert (
                await client.get(f"/api/v1/orgs/{seed['org_id']}/api-keys")
            ).status_code == 403
            assert (
                await client.delete(
                    f"/api/v1/orgs/{seed['org_id']}/api-keys/{uuid.uuid4()}",
                )
            ).status_code == 403
    finally:
        await _cleanup(session_factory, org_ids)


async def test_api_keys_blocks_cross_tenant_revoke_and_missing_key(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory)
        seed_b = await _seed_org(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_b = _build_app(db_engine, session_factory, actor_user_id=seed_b["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            created_b = await client_b.post(
                f"/api/v1/orgs/{seed_b['org_id']}/api-keys",
                json={"name": "Org B CI"},
            )
            assert created_b.status_code == 201
            key_b_id = created_b.json()["id"]

        app_a = _build_app(db_engine, session_factory, actor_user_id=seed_a["admin_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            assert (
                await client_a.delete(f"/api/v1/orgs/{seed_a['org_id']}/api-keys/{key_b_id}")
            ).status_code == 404
            assert (
                await client_a.delete(f"/api/v1/orgs/{seed_b['org_id']}/api-keys/{key_b_id}")
            ).status_code == 403
            assert (
                await client_a.delete(f"/api/v1/orgs/{seed_a['org_id']}/api-keys/{uuid.uuid4()}")
            ).status_code == 404
    finally:
        await _cleanup(session_factory, org_ids)


async def test_api_keys_enforces_guc_rls_fail_closed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory)
        seed_b = await _seed_org(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        async with session_factory() as session:
            session.add_all([
                ApiKey(
                    organization_id=seed_a["org_id"],
                    name="Org A Key",
                    key_prefix="secscan_k_aaaaaa",
                    key_hash=uuid.uuid4().hex + uuid.uuid4().hex,
                    scopes=["scans:trigger"],
                ),
                ApiKey(
                    organization_id=seed_b["org_id"],
                    name="Org B Key",
                    key_prefix="secscan_k_bbbbbb",
                    key_hash=uuid.uuid4().hex + uuid.uuid4().hex,
                    scopes=["findings:read"],
                ),
            ])
            await session.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_test_role') "
                    "THEN CREATE ROLE app_rls_test_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_test_role"))
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_test_role"
                )
            )
            await session.commit()

        # Without context -> 0 rows.
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_test_role"))
            rows = (await rls_sess.execute(select(ApiKey.id))).scalars().all()
            assert rows == []

        # Scoped to org_a -> only org_a key visible; cross-tenant insert rejected.
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_test_role"))
            await set_tenant_rls_context(rls_sess, seed_a["org_id"])
            org_vals = (await rls_sess.execute(select(ApiKey.organization_id))).scalars().all()
            assert org_vals == [seed_a["org_id"]]

            with pytest.raises(DBAPIError):
                await rls_sess.execute(
                    text(
                        "INSERT INTO api_keys (organization_id, name, key_prefix, key_hash) "
                        "VALUES (:org_id, 'evil', 'secscan_k_cccccc', :h)"
                    ),
                    {"org_id": seed_b["org_id"], "h": uuid.uuid4().hex + uuid.uuid4().hex},
                )
            await rls_sess.rollback()
    finally:
        await _cleanup(session_factory, org_ids)


# ---------------------------------------------------------------------------
# 2. Owner-Only Organization Purge API (DELETE /api/v1/orgs/{org_id})
# ---------------------------------------------------------------------------


async def test_delete_org_owner_creates_idempotent_purge_job_audits_and_enqueues(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    purge_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        queue = _RecordingQueue()
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["owner_id"],
            queue=queue,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r1 = await client.delete(f"/api/v1/orgs/{seed['org_id']}")
            assert r1.status_code == 202
            b1 = r1.json()
            purge_job_id = uuid.UUID(b1["purge_job_id"])
            purge_ids.append(purge_job_id)
            assert b1["organization_id"] == str(seed["org_id"])
            assert b1["state"] == "requested"
            assert b1["requested_at"] is not None

            # Second DELETE is idempotent and returns the same purge_job_id.
            r2 = await client.delete(f"/api/v1/orgs/{seed['org_id']}")
            assert r2.status_code == 202
            assert r2.json()["purge_job_id"] == str(purge_job_id)

        assert len(queue.purge_jobs) == 2
        assert queue.purge_jobs[0]["purge_job_id"] == str(purge_job_id)

        async with session_factory() as session:
            org = await session.get(Organization, seed["org_id"])
            assert org is not None
            assert org.purge_state == "requested"
            assert org.purge_requested_at is not None

            purge_row = await session.get(OrgPurgeJob, purge_job_id)
            assert purge_row is not None
            assert purge_row.idempotency_key == f"purge:{seed['org_id']}"
            assert purge_row.requested_by == seed["owner_id"]

            audits = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == seed["org_id"],
                        AuditLog.action == "org.purge_requested",
                    )
                )
            ).scalars().all()
            assert len(audits) == 2
    finally:
        await _cleanup(session_factory, org_ids, purge_ids)


@pytest.mark.parametrize("role_key", ["admin_id", "member_id", "viewer_id"])
async def test_delete_org_rejects_non_owner_roles_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    role_key: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        queue = _RecordingQueue()
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed[role_key],
            queue=queue,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.delete(f"/api/v1/orgs/{seed['org_id']}")
        assert resp.status_code == 403
        assert queue.purge_jobs == []
    finally:
        await _cleanup(session_factory, org_ids)


async def test_delete_org_blocks_cross_tenant_owner_and_handles_queue_outage(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    purge_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory)
        seed_b = await _seed_org(session_factory)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_a = _build_app(db_engine, session_factory, actor_user_id=seed_a["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            # Org A owner trying to delete Org B -> 403.
            assert (await client_a.delete(f"/api/v1/orgs/{seed_b['org_id']}")).status_code == 403

        failing_queue = _RecordingQueue(fail_with=ConnectionError("Redis down"))
        app_fail = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed_a["owner_id"],
            queue=failing_queue,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_fail),
            base_url="http://testserver",
        ) as client_fail:
            resp = await client_fail.delete(f"/api/v1/orgs/{seed_a['org_id']}")
            assert resp.status_code == 503
            assert resp.headers["content-type"].startswith("application/problem+json")

        async with session_factory() as session:
            jobs = (
                await session.execute(
                    select(OrgPurgeJob.id).where(
                        OrgPurgeJob.idempotency_key == f"purge:{seed_a['org_id']}"
                    )
                )
            ).scalars().all()
            purge_ids.extend(jobs)
    finally:
        await _cleanup(session_factory, org_ids, purge_ids)


async def test_seed_dev_refuses_non_development_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.scripts import seed_dev

    fake_settings: Any = type("FakeSettings", (), {"env": "production"})()
    monkeypatch.setattr(seed_dev, "get_settings", lambda: fake_settings)
    with pytest.raises(RuntimeError, match="ENV=development"):
        await seed_dev.seed_dev_workspace()


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"name": "", "scopes": ["scans:trigger"]},
        {"name": "Invalid Scope", "scopes": ["admin:superuser"]},
        {"name": "Empty Scopes", "scopes": []},
    ],
)
async def test_api_keys_rejects_invalid_payloads_with_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_payload: dict[str, Any],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/api-keys",
                json=bad_payload,
            )
        assert resp.status_code == 422
    finally:
        await _cleanup(session_factory, org_ids)


async def test_api_keys_owner_defaults_scopes_and_revocation_is_idempotent(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_org(session_factory)
        org_ids.append(seed["org_id"])
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner_id"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/api-keys",
                json={"name": "Default Scope Key"},
            )
            assert created.status_code == 201
            body = created.json()
            assert body["scopes"] == ["scans:trigger", "findings:read"]
            key_id = body["id"]

            assert (
                await client.delete(f"/api/v1/orgs/{seed['org_id']}/api-keys/{key_id}")
            ).status_code == 204
            # Second revoke remains 204 (idempotent).
            assert (
                await client.delete(f"/api/v1/orgs/{seed['org_id']}/api-keys/{key_id}")
            ).status_code == 204
    finally:
        await _cleanup(session_factory, org_ids)
