"""Integration, RBAC, and RLS tests for Notification Delivery History API v1 (Build #16)."""

import json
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
from app.core.crypto import encrypt_config
from app.core.redis import get_redis
from app.db.repositories import notification_repo
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    NotificationChannel,
    Organization,
    OrganizationMember,
    WebhookDelivery,
)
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


async def _seed_org_and_channel(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str = "deliv",
    webhook_url: str = "https://hooks.sec-mock.example.com/secret-path-999",
    signing_key: str | None = None,
) -> dict[str, uuid.UUID | str]:
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    resolved_signing_key = (
        signing_key if signing_key is not None else "whsec_" + "super_secret_signing_value_1234"
    )

    async with session_factory() as session:
        org = Organization(name=f"Org {slug}", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()

        session.add_all(
            [
                OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
                OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
            ]
        )

        channel = NotificationChannel(
            organization_id=org.id,
            name="Primary SOC Webhook",
            channel_type="webhook",
            encrypted_config=encrypt_config(
                {"url": webhook_url, "secret": resolved_signing_key},
                _TEST_AES_KEY,
            ),
            min_severity="high",
            is_enabled=True,
        )
        session.add(channel)
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "viewer_id": viewer_id,
            "channel_id": channel.id,
            "secret_url": webhook_url,
            "signing_secret": resolved_signing_key,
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


async def test_list_channel_deliveries_ordered_newest_first_and_respects_limit(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    try:
        async with session_factory() as session:
            d1 = WebhookDelivery(
                organization_id=org_id,
                channel_id=channel_id,
                attempt_number=1,
                http_status=500,
                status="failed",
                error_detail="Endpoint returned HTTP 500",
                created_at=t0,
            )
            d2 = WebhookDelivery(
                organization_id=org_id,
                channel_id=channel_id,
                attempt_number=2,
                http_status=202,
                status="delivered",
                error_detail=None,
                created_at=t0 + timedelta(minutes=5),
            )
            d3 = WebhookDelivery(
                organization_id=org_id,
                channel_id=channel_id,
                attempt_number=1,
                http_status=None,
                status="pending",
                error_detail=None,
                created_at=t0 + timedelta(minutes=10),
            )
            session.add_all([d1, d2, d3])
            await session.commit()
            expected_ids = [str(d3.id), str(d2.id)]

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries",
                params={"limit": 2},
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["channel_id"] == str(channel_id)
        assert [item["id"] for item in body["items"]] == expected_ids
        assert body["items"][0]["status"] == "pending"
        assert body["items"][1]["status"] == "delivered"
        assert body["items"][1]["http_status"] == 202
        assert body["items"][1]["attempt_number"] == 2
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_empty_channel_returns_empty_list(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries"
            )

        assert resp.status_code == 200
        assert resp.json() == {"channel_id": str(channel_id), "items": []}
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("bad_limit", [0, 500])
async def test_list_channel_deliveries_invalid_limit_returns_rfc7807_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_limit: int,
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries",
                params={"limit": bad_limit},
            )
        assert resp.status_code == 422
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_allows_viewer_and_rejects_unauthenticated(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        app_viewer = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        app_unauth = _build_app(db_engine, session_factory, actor_user_id=None)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_viewer),
            base_url="http://testserver",
        ) as client:
            r_ok = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries"
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_unauth),
            base_url="http://testserver",
        ) as client:
            r_401 = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries"
            )

        assert r_ok.status_code == 200
        assert r_401.status_code == 401
        assert r_401.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_rejects_api_key_human_only(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        auth = AuthContext(user_id=owner_id, organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            _rec, plaintext = await svc.create_api_key(
                auth,
                name="Machine Key",
                scopes=["findings:read"],
                ip_address="127.0.0.1",
            )

        app = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries",
                headers={"X-API-Key": plaintext},
            )
        assert resp.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_cross_tenant_channel_returns_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_and_channel(session_factory, prefix="deliv-a")
        seed_b = await _seed_org_and_channel(session_factory, prefix="deliv-b")
        org_a = seed_a["org_id"]
        chan_a = seed_a["channel_id"]
        org_b = seed_b["org_id"]
        viewer_b = seed_b["viewer_id"]
        assert isinstance(org_a, uuid.UUID)
        assert isinstance(chan_a, uuid.UUID)
        assert isinstance(org_b, uuid.UUID)
        assert isinstance(viewer_b, uuid.UUID)
        org_ids.extend([org_a, org_b])

        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            r_404 = await client.get(
                f"/api/v1/orgs/{org_b}/notification-channels/{chan_a}/deliveries"
            )
            r_403 = await client.get(
                f"/api/v1/orgs/{org_a}/notification-channels/{chan_a}/deliveries"
            )
            r_missing = await client.get(
                f"/api/v1/orgs/{org_b}/notification-channels/{uuid.uuid4()}/deliveries"
            )

        assert r_404.status_code == 404
        assert r_404.headers["content-type"].startswith("application/problem+json")
        assert r_403.status_code == 403
        assert r_missing.status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_list_channel_deliveries_never_exposes_channel_secrets(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_id = seed["channel_id"]
    secret_url = str(seed["secret_url"])
    signing_secret = str(seed["signing_secret"])
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add(
                WebhookDelivery(
                    organization_id=org_id,
                    channel_id=channel_id,
                    attempt_number=1,
                    http_status=200,
                    status="delivered",
                    error_detail=None,
                )
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries"
            )

        assert resp.status_code == 200
        serialized = json.dumps(resp.json())
        assert secret_url not in serialized
        assert signing_secret not in serialized
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_direct_notification_repo_deliveries_fails_closed_without_rls_guc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    try:
        async with session_factory() as session:
            session.add(
                WebhookDelivery(
                    organization_id=org_id,
                    channel_id=channel_id,
                    attempt_number=1,
                    http_status=200,
                    status="delivered",
                )
            )
            await session.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_deliv_role') "
                    "THEN CREATE ROLE app_rls_deliv_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_deliv_role"))
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_deliv_role"
                )
            )
            await session.commit()

        # Without SET LOCAL app.current_org_id -> MUST return 0 rows (fail-closed!)
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_deliv_role"))
            rows_no_ctx = await notification_repo.list_channel_deliveries(
                rls_sess,
                org_id,
                channel_id,
            )
            assert rows_no_ctx == []

        # With matching SET LOCAL app.current_org_id -> returns exact tenant delivery row
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_deliv_role"))
            await set_tenant_rls_context(rls_sess, org_id)
            rows_ok = await notification_repo.list_channel_deliveries(
                rls_sess,
                org_id,
                channel_id,
            )
            assert len(rows_ok) == 1
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_isolates_sibling_channels_in_same_org(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    channel_a = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(channel_a, uuid.UUID)

    try:
        async with session_factory() as session:
            channel_b = NotificationChannel(
                organization_id=org_id,
                name="Sibling Slack",
                channel_type="slack",
                encrypted_config=encrypt_config(
                    {"url": "https://hooks.sibling.example.com/hook"},
                    _TEST_AES_KEY,
                ),
                min_severity="medium",
                is_enabled=True,
            )
            session.add(channel_b)
            await session.flush()

            session.add_all(
                [
                    WebhookDelivery(
                        organization_id=org_id,
                        channel_id=channel_a,
                        attempt_number=1,
                        http_status=200,
                        status="delivered",
                    ),
                    WebhookDelivery(
                        organization_id=org_id,
                        channel_id=channel_b.id,
                        attempt_number=1,
                        http_status=503,
                        status="failed",
                        error_detail="Sibling failure",
                    ),
                ]
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/notification-channels/{channel_a}/deliveries"
            )

        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 1
        assert items[0]["channel_id"] == str(channel_a)
        assert items[0]["status"] == "delivered"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_list_channel_deliveries_allows_member_admin_and_owner_roles(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_and_channel(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    channel_id = seed["channel_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(channel_id, uuid.UUID)

    member_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    try:
        async with session_factory() as session:
            session.add_all(
                [
                    OrganizationMember(organization_id=org_id, user_id=member_id, role="member"),
                    OrganizationMember(organization_id=org_id, user_id=admin_id, role="admin"),
                ]
            )
            await session.commit()

        for uid in (member_id, admin_id, owner_id):
            app = _build_app(db_engine, session_factory, actor_user_id=uid)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp = await client.get(
                    f"/api/v1/orgs/{org_id}/notification-channels/{channel_id}/deliveries"
                )
            assert resp.status_code == 200
    finally:
        await _cleanup_orgs(session_factory, [org_id])
