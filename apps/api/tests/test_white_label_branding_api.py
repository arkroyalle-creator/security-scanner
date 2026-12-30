"""Build #27 API tests: White-Label Agency Branding Settings, Plan Gate & Audit Trail."""

import base64
import json
import struct
import uuid
import zlib
from collections.abc import AsyncIterator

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
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import AuditLog, Organization, OrganizationMember

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


def _make_valid_1x1_png_bytes() -> bytes:
    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x0f\x76\x6e")
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _make_valid_1x1_png_data_uri() -> str:
    b64 = base64.b64encode(_make_valid_1x1_png_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _NoopScanQueue:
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


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    acting_user_id: uuid.UUID,
) -> FastAPI:
    base_settings = get_settings()
    test_settings = Settings(
        ENV="development",
        APP_NAME="SecScan-Branding-Test",
        REDIS_URL=RedisDsn("redis://redis:6379/0"),
        DATABASE_URL=PostgresDsn(str(base_settings.database_url)),
        JWT_DEV_BYPASS=True,
        IP_HASH_SALT="branding-test-salt-min-16-chars",
        CHANNEL_ENCRYPTION_KEY=_TEST_AES_KEY,
    )
    app = create_app(settings=test_settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_scan_queue] = lambda: _NoopScanQueue()
    app.dependency_overrides[get_current_user_id] = lambda: acting_user_id
    return app


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plan_tier: str,
) -> tuple[uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    async with session_factory() as session:
        session.add(
            Organization(
                id=org_id,
                name=f"Branding Org {org_id.hex[:6]}",
                slug=f"brand-{org_id.hex[:10]}",
                plan_tier=plan_tier,
                max_domains=25 if plan_tier == "agency" else 3,
                max_scans_per_month=500 if plan_tier == "agency" else 50,
            )
        )
        session.add(
            OrganizationMember(
                organization_id=org_id,
                user_id=owner_id,
                role="owner",
            )
        )
        await session.commit()
    return (org_id, owner_id)


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id == org_id))
        await session.commit()


async def test_agency_org_saves_white_label_branding_persists_and_audits_without_raw_logo(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, owner_id = await _seed_org(session_factory, plan_tier="agency")
    png_uri = _make_valid_1x1_png_data_uri()
    b64_payload = png_uri.split(",", 1)[1]

    try:
        app = _build_app(db_engine, session_factory, acting_user_id=owner_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            patch_res = await client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={
                    "brand_display_name": "  Acme \u202eCyber Advisory  ",
                    "brand_primary_color": "#0F766E",
                    "brand_logo_data_uri": png_uri,
                },
            )
            assert patch_res.status_code == 200
            body = patch_res.json()
            assert body["white_label_enabled"] is True
            assert body["brand_display_name"] == "Acme Cyber Advisory"
            assert body["brand_primary_color"] == "#0f766e"
            assert body["brand_logo_data_uri"] == png_uri

            # Verify persistence across GET /settings
            get_res = await client.get(f"/api/v1/orgs/{org_id}/settings")
            assert get_res.status_code == 200
            fetched = get_res.json()
            assert fetched["white_label_enabled"] is True
            assert fetched["brand_display_name"] == "Acme Cyber Advisory"
            assert fetched["brand_primary_color"] == "#0f766e"
            assert fetched["brand_logo_data_uri"] == png_uri

            # Verify audit_logs entry exists and NEVER persists raw base64 logo bytes
            async with session_factory() as session:
                logs = (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action == "org.branding_updated",
                        )
                    )
                ).scalars().all()
                assert len(logs) == 1
                meta = logs[0].event_metadata
                assert meta["brand_display_name"] == "Acme Cyber Advisory"
                assert meta["brand_primary_color"] == "#0f766e"
                assert meta["has_logo"] is True
                assert b64_payload not in json.dumps(meta)

            # Clearing logo with null succeeds cleanly
            clear_res = await client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"brand_logo_data_uri": None},
            )
            assert clear_res.status_code == 200
            assert clear_res.json()["brand_logo_data_uri"] is None
            assert clear_res.json()["brand_display_name"] == "Acme Cyber Advisory"
    finally:
        await _cleanup_org(session_factory, org_id)


@pytest.mark.parametrize("plan_tier", ["free", "starter", "pro"])
async def test_non_agency_orgs_rejected_with_403_for_white_label_branding(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    plan_tier: str,
) -> None:
    org_id, owner_id = await _seed_org(session_factory, plan_tier=plan_tier)
    try:
        app = _build_app(db_engine, session_factory, acting_user_id=owner_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            get_res = await client.get(f"/api/v1/orgs/{org_id}/settings")
            assert get_res.status_code == 200
            assert get_res.json()["white_label_enabled"] is False

            res = await client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"brand_display_name": "Unauthorized Brand"},
            )
            assert res.status_code == 403
            assert res.json()["detail"] == "White-label branding requires the Agency plan."

            # Clearing fields (null) is always permitted even on non-Agency plans
            clear_res = await client.patch(
                f"/api/v1/orgs/{org_id}/settings",
                json={"brand_display_name": None, "brand_logo_data_uri": None},
            )
            assert clear_res.status_code == 200
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_invalid_branding_payloads_rejected_with_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, owner_id = await _seed_org(session_factory, plan_tier="agency")
    svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode("ascii")
    spoofed_png_b64 = base64.b64encode(b"this is plain text not a png").decode("ascii")
    oversized_png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + (b"\x00" * 131_072)).decode(
        "ascii"
    )
    html_b64 = base64.b64encode(b"<html><body>xss</body></html>").decode("ascii")

    bad_payloads: list[dict[str, object]] = [
        {"brand_logo_data_uri": "http://evil.com/logo.png"},
        {"brand_logo_data_uri": "https://evil.com/logo.png"},
        {"brand_logo_data_uri": "file:///etc/passwd"},
        {"brand_logo_data_uri": f"data:image/svg+xml;base64,{svg_b64}"},
        {"brand_logo_data_uri": f"data:text/html;base64,{html_b64}"},
        {"brand_logo_data_uri": f"data:image/png;base64,{spoofed_png_b64}"},
        {"brand_logo_data_uri": f"data:image/png;base64,{oversized_png_b64}"},
        {"brand_logo_data_uri": "data:image/png;base64,!!!not-valid-base64!!!"},
        {"brand_primary_color": "#112233; url(http://evil)"},
        {"brand_primary_color": "#fff"},
        {"brand_display_name": "A" * 81},
        {"brand_display_name": "\u202e   "},
        {},
    ]

    try:
        app = _build_app(db_engine, session_factory, acting_user_id=owner_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            for payload in bad_payloads:
                res = await client.patch(f"/api/v1/orgs/{org_id}/settings", json=payload)
                assert res.status_code == 422, (
                    f"Expected 422 for payload {payload!r}, got {res.status_code}"
                )
    finally:
        await _cleanup_org(session_factory, org_id)
