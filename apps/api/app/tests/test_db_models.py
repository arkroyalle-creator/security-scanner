"""Database integration tests for multi-tenant models, constraints, cascades, and /readyz."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings
from app.core.redis import AsyncRedisClient, get_redis
from app.db.session import AsyncDbPinger, SqlAlchemyDbPinger, get_db_pinger, ping_db
from app.main import create_app
from app.models import Domain, Organization, OrganizationMember


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _UnreachableRedisStub:
    async def ping(self) -> bool:
        return False

    async def aclose(self) -> None:
        return None


class _UnreachableDbStub:
    async def ping(self, timeout_seconds: float) -> bool:
        return False


def _build_readyz_app(
    redis_stub: AsyncRedisClient,
    db_pinger: AsyncDbPinger,
    *,
    ping_timeout_seconds: float = 1.0,
) -> FastAPI:
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn("postgresql+asyncpg://secscan:test@localhost:5432/secscan"),
        log_level="WARNING",
        redis_ping_timeout_seconds=ping_timeout_seconds,
        db_ping_timeout_seconds=ping_timeout_seconds,
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)
    app.dependency_overrides[get_redis] = lambda: redis_stub
    app.dependency_overrides[get_db_pinger] = lambda: db_pinger
    return app


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    """Function-scoped AsyncEngine with NullPool to avoid cross-loop asyncpg state."""
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Session factory bound to the function-scoped AsyncEngine."""
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def test_core_models_crud_and_updated_at_trigger(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    slug = f"acme-{uuid.uuid4().hex[:12]}"
    user_id = uuid.uuid4()
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org = Organization(name="Acme Security", slug=slug, billing_email="sec@acme.test")
            session.add(org)
            await session.flush()
            org_id = org.id

            member = OrganizationMember(organization_id=org.id, user_id=user_id, role="owner")
            expires_at = datetime.now(UTC) + timedelta(days=90)
            domain = Domain(
                organization_id=org.id,
                hostname="acme.example.com",
                verification_token=f"secscan-verify={'a' * 64}",
                verification_expires_at=expires_at,
                next_scan_at=datetime.now(UTC) + timedelta(hours=6),
                last_security_score=92,
            )
            session.add_all([member, domain])
            await session.commit()

        async with session_factory() as session:
            fetched_org = await session.get(Organization, org_id)
            assert fetched_org is not None
            assert fetched_org.plan_tier == "free"
            assert fetched_org.max_domains == 1
            assert fetched_org.max_subdomains_per_domain == 15
            assert fetched_org.max_scans_per_month == 4
            assert fetched_org.report_language == "en"
            assert fetched_org.billing_provider == "manual"
            assert fetched_org.created_at is not None
            assert fetched_org.updated_at is not None

            # Force updated_at into the past so the BEFORE UPDATE trigger delta is deterministic.
            past_ts = datetime.now(UTC) - timedelta(days=1)
            await session.execute(
                text("UPDATE organizations SET updated_at = :ts WHERE id = :org_id"),
                {"ts": past_ts, "org_id": org_id},
            )
            await session.commit()

        async with session_factory() as session:
            fetched_org = await session.get(Organization, org_id)
            assert fetched_org is not None
            fetched_org.name = "Acme Security Corp"
            await session.commit()
            await session.refresh(fetched_org)
            assert fetched_org.name == "Acme Security Corp"
            assert fetched_org.updated_at > datetime.now(UTC) - timedelta(minutes=5)

            domain_result = await session.execute(
                select(Domain).where(Domain.organization_id == org_id),
            )
            fetched_domain = domain_result.scalar_one()
            assert fetched_domain.hostname == "acme.example.com"
            assert fetched_domain.verification_method == "dns_txt"
            assert fetched_domain.is_verified is False
            assert fetched_domain.scan_cadence == "weekly"
            assert fetched_domain.preferred_scan_hour_utc == 2
            assert fetched_domain.last_security_score == 92

            fetched_domain.is_verified = True
            fetched_domain.verified_at = datetime.now(UTC)
            await session.commit()
            await session.refresh(fetched_domain)
            assert fetched_domain.is_verified is True

            await session.delete(fetched_domain)
            await session.commit()

            remaining_domains = (
                await session.execute(select(Domain).where(Domain.organization_id == org_id))
            ).scalars().all()
            assert remaining_domains == []
    finally:
        if org_id is not None:
            async with session_factory() as cleanup_session:
                await cleanup_session.execute(
                    delete(Organization).where(Organization.id == org_id),
                )
                await cleanup_session.commit()


async def test_unique_organization_hostname_constraint_and_tenant_scoping(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    created_org_ids: list[uuid.UUID] = []
    shared_hostname = f"app-{uuid.uuid4().hex[:8]}.example.com"

    try:
        async with session_factory() as session:
            org_a = Organization(name="Tenant A", slug=f"tenant-a-{uuid.uuid4().hex[:8]}")
            org_b = Organization(name="Tenant B", slug=f"tenant-b-{uuid.uuid4().hex[:8]}")
            session.add_all([org_a, org_b])
            await session.flush()
            created_org_ids.extend([org_a.id, org_b.id])

            session.add(
                Domain(
                    organization_id=org_a.id,
                    hostname=shared_hostname,
                    verification_token=f"secscan-verify={'1' * 64}",
                )
            )
            # Another tenant may register the same hostname independently.
            session.add(
                Domain(
                    organization_id=org_b.id,
                    hostname=shared_hostname,
                    verification_token=f"secscan-verify={'2' * 64}",
                )
            )
            await session.commit()

        # Duplicate (organization_id, hostname) inside the same tenant MUST fail.
        async with session_factory() as session:
            session.add(
                Domain(
                    organization_id=created_org_ids[0],
                    hostname=shared_hostname,
                    verification_token=f"secscan-verify={'3' * 64}",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if created_org_ids:
            async with session_factory() as cleanup_session:
                await cleanup_session.execute(
                    delete(Organization).where(Organization.id.in_(created_org_ids)),
                )
                await cleanup_session.commit()


async def test_domain_hostname_lowercase_check_constraint_enforced(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org = Organization(name="Case Check Org", slug=f"case-{uuid.uuid4().hex[:8]}")
            session.add(org)
            await session.commit()
            org_id = org.id

        async with session_factory() as session:
            session.add(
                Domain(
                    organization_id=org_id,
                    hostname="MixedCase.Example.COM",
                    verification_token=f"secscan-verify={'b' * 64}",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()
    finally:
        if org_id is not None:
            async with session_factory() as cleanup_session:
                await cleanup_session.execute(
                    delete(Organization).where(Organization.id == org_id),
                )
                await cleanup_session.commit()


async def test_cascade_delete_from_organizations_removes_members_and_domains(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org = Organization(name="Cascade Org", slug=f"cascade-{uuid.uuid4().hex[:8]}")
            session.add(org)
            await session.flush()
            org_id = org.id

            session.add_all(
                [
                    OrganizationMember(
                        organization_id=org.id,
                        user_id=uuid.uuid4(),
                        role="owner",
                    ),
                    OrganizationMember(
                        organization_id=org.id,
                        user_id=uuid.uuid4(),
                        role="viewer",
                    ),
                    Domain(
                        organization_id=org.id,
                        hostname=f"cascade-{uuid.uuid4().hex[:6]}.example.com",
                        verification_token=f"secscan-verify={'c' * 64}",
                    ),
                ]
            )
            await session.commit()

        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()

        async with session_factory() as session:
            members = (
                await session.execute(
                    select(OrganizationMember).where(
                        OrganizationMember.organization_id == org_id,
                    ),
                )
            ).scalars().all()
            domains = (
                await session.execute(
                    select(Domain).where(Domain.organization_id == org_id),
                )
            ).scalars().all()
            assert members == []
            assert domains == []
            org_id = None
    finally:
        if org_id is not None:
            async with session_factory() as cleanup_session:
                await cleanup_session.execute(
                    delete(Organization).where(Organization.id == org_id),
                )
                await cleanup_session.commit()


async def test_migration_created_partial_index_and_triggers(db_engine: AsyncEngine) -> None:
    async with db_engine.connect() as conn:
        index_def = await conn.scalar(
            text(
                "SELECT indexdef FROM pg_indexes "
                "WHERE schemaname = 'public' AND indexname = 'idx_domains_due_scans'"
            )
        )
        assert index_def is not None
        assert "is_verified = true" in index_def
        assert "scan_cadence <> 'manual'" in index_def

        triggers_result = await conn.execute(
            text(
                "SELECT tgname FROM pg_trigger "
                "WHERE NOT tgisinternal AND tgname IN ('trg_orgs_updated', 'trg_domains_updated')"
            )
        )
        trigger_names = {str(row[0]) for row in triggers_result.fetchall()}
        assert trigger_names == {"trg_orgs_updated", "trg_domains_updated"}


async def test_readyz_returns_503_when_postgres_is_unreachable() -> None:
    app = _build_readyz_app(_HealthyRedisStub(), _UnreachableDbStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "redis": "ok", "postgres": "unreachable"}


async def test_readyz_returns_503_when_both_redis_and_postgres_fail() -> None:
    app = _build_readyz_app(_UnreachableRedisStub(), _UnreachableDbStub())
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "redis": "unreachable",
        "postgres": "unreachable",
    }


async def test_ping_db_and_readyz_handle_real_unreachable_engine() -> None:
    broken_engine = create_async_engine(
        "postgresql+asyncpg://secscan:bad@127.0.0.1:1/secscan",
        poolclass=NullPool,
        connect_args={"timeout": 0.2},
    )
    try:
        assert await ping_db(broken_engine, timeout_seconds=0.5) is False

        app = _build_readyz_app(
            _HealthyRedisStub(),
            SqlAlchemyDbPinger(broken_engine),
            ping_timeout_seconds=0.5,
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.get("/readyz")

        assert response.status_code == 503
        assert response.json() == {
            "status": "not_ready",
            "redis": "ok",
            "postgres": "unreachable",
        }
    finally:
        await broken_engine.dispose()


async def test_ping_db_and_readyz_succeed_against_live_postgres(db_engine: AsyncEngine) -> None:
    assert await ping_db(db_engine, timeout_seconds=2.0) is True

    app = _build_readyz_app(_HealthyRedisStub(), SqlAlchemyDbPinger(db_engine))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "redis": "ok", "postgres": "ok"}
